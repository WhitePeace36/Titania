/*
 * Trident <object> / ActiveX Control Host (mshtml_activex.cpp)
 *
 * Implements CoCreateInstance instantiation for <object classid="clsid:...">,
 * IObjectSafety, IOleControl::FreezeEvents, IQuickActivate, IOleClientSite /
 * IAdviseSinkEx / IPropertyNotifySink / IOleInPlaceSiteEx / IOleControlSite /
 * IBindHost / IServiceProvider, IPropertyBag / IPropertyBag2 for <param>,
 * IProvideClassInfo / IConnectionPoint event binding, IDispatch forwarding,
 * arbitrary interface wrapping, and clean COM teardown.
 */

#include "mshtml_internal.h"
#include "user.h"
#include "util/ascii.h"
#include "util/box_vec.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/call_refs.h"
#include "util/guest_copy.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/com_cold.h"
#include "util/sysv_lock.h"

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace tt_mshtml {

/* Preallocated control-block allocator so std::shared_ptr never calls throwing operator new under -fno-exceptions. */
template <class T>
struct AxPreallocAlloc {
    using value_type = T;
    void *mem;
    explicit AxPreallocAlloc(void *m) noexcept : mem(m) {}
    template <class U> AxPreallocAlloc(const AxPreallocAlloc<U> &o) noexcept : mem(o.mem) {}
    T *allocate(size_t) noexcept
    {
        static_assert(sizeof(T) <= 64 && alignof(T) <= alignof(max_align_t), "control block exceeds 64B");
        void *p = mem;
        mem = nullptr;
        return static_cast<T *>(p);
    }
    void deallocate(T *p, size_t) noexcept { free(p); }
    template <class U> bool operator==(const AxPreallocAlloc<U> &) const noexcept { return true; }
    template <class U> bool operator!=(const AxPreallocAlloc<U> &) const noexcept { return false; }
};

template <class T, class... Args>
static std::shared_ptr<T> ax_make_shared_nothrow(Args &&...args)
{
    void *cb = malloc(64);
    if (!cb) return {};
    T *raw = new (std::nothrow) T(std::forward<Args>(args)...);
    if (!raw) { free(cb); return {}; }
    return std::shared_ptr<T>(raw, std::default_delete<T>(), AxPreallocAlloc<char>(cb));
}

#define AX_GUID(name, l, w1, w2, b1,b2,b3,b4,b5,b6,b7,b8) \
    static constexpr GUID name = { l, w1, w2, { b1,b2,b3,b4,b5,b6,b7,b8 } }

AX_GUID(IID_IDispatch_ax,            0x00020400, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IDispatchEx_ax,          0xA6EF9860, 0xC720, 0x11D0, 0x93,0x37, 0x00,0xA0,0xC9,0x0D,0xCA,0xA9);
AX_GUID(IID_IObjectSafety_ax,        0xCB5BDC81, 0x93C1, 0x11CF, 0x8F,0x20, 0x00,0x80,0x5F,0x2C,0xD0,0x64);
AX_GUID(IID_IOleObject_ax,           0x00000112, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IOleControl_ax,          0xB196B288, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA, 0x00,0x34,0x1D,0x07);
AX_GUID(IID_IOleClientSite_ax,       0x00000118, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IAdviseSink_ax,          0x0000010F, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IAdviseSinkEx_ax,        0x3AF24290, 0x0C96, 0x11CE, 0xA0,0xCF, 0x00,0xAA, 0x00,0x60,0x0A,0xB8);
AX_GUID(IID_IPropertyNotifySink_ax,  0x9BFBBC02, 0xEFF1, 0x101A, 0x84,0xED, 0x00,0xAA, 0x00,0x34,0x1D,0x07);
AX_GUID(IID_IOleWindow_ax,           0x00000114, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IOleInPlaceSite_ax,      0x00000119, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IOleInPlaceSiteEx_ax,    0x9C2CAD80, 0x3424, 0x11CF, 0xB6,0x70, 0x00,0xAA, 0x00,0x4C,0xD6,0xD8);
AX_GUID(IID_IOleInPlaceObject_ax,    0x00000113, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IOleInPlaceFrame_ax,     0x00000116, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IOleInPlaceUIWindow_ax,  0x00000115, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IOleControlSite_ax,      0xB196B289, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA, 0x00,0x34,0x1D,0x07);
AX_GUID(IID_IBindHost_ax,            0xFC4801A1, 0x2BA9, 0x11CF, 0xA2,0x29, 0x00,0xAA, 0x00,0x3D,0x73,0x52);
AX_GUID(IID_IServiceProvider_ax,     0x6D5140C1, 0x7436, 0x11CE, 0x80,0x34, 0x00,0xAA, 0x00,0x60,0x09,0xFA);
AX_GUID(IID_IQuickActivate_ax,       0xCF51ED10, 0x62FE, 0x11CF, 0xBF,0x86, 0x00,0xA0, 0xC9,0x03,0x48,0x36);
AX_GUID(IID_IViewObject_ax,          0x0000010D, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IViewObject2_ax,         0x00000127, 0x0000, 0x0000, 0xC0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46);
AX_GUID(IID_IViewObjectEx_ax,        0x3AF24292, 0x0C96, 0x11CE, 0xA0,0xCF, 0x00,0xAA, 0x00,0x60,0x0A,0xB8);
AX_GUID(IID_IPropertyBag_ax,         0x55272A00, 0x42CB, 0x11CE, 0x81,0x35, 0x00,0xAA, 0x00,0x4B,0xB8,0x51);
AX_GUID(IID_IPropertyBag2_ax,        0x22F55882, 0x280B, 0x11D0, 0xA8,0xA9, 0x00,0xA0, 0xC9,0x0C,0x20,0x04);
AX_GUID(IID_IPersistPropertyBag_ax,  0x37D84F60, 0x42CB, 0x11CE, 0x81,0x35, 0x00,0xAA, 0x00,0x4B,0xB8,0x51);
AX_GUID(IID_IPersistStreamInit_ax,   0x7FD52380, 0x4E07, 0x101B, 0xAE,0x2D, 0x08,0x00, 0x2B,0x2E,0xC7,0x13);
AX_GUID(IID_IProvideClassInfo_ax,    0xB196B283, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA, 0x00,0x34,0x1D,0x07);
AX_GUID(IID_IProvideClassInfo2_ax,   0xA6BC3AC0, 0xDBAA, 0x11CE, 0x9D,0xE3, 0x00,0xAA, 0x00,0x4B,0xB8,0x51);
AX_GUID(IID_IConnectionPointCont_ax, 0xB196B284, 0xBAB4, 0x101A, 0xB6,0x9C, 0x00,0xAA, 0x00,0x34,0x1D,0x07);
AX_GUID(IID_IHTMLWindow2_ax,         0x332C4427, 0x26CB, 0x11D0, 0xB4,0x83, 0x00,0xC0, 0x4F,0xD9,0x01,0x19);

static constexpr DISPID kDispidReadyState  = -525;
static constexpr DISPID kDispidValid       = -524;
static constexpr DISPID kDispidEnabled     = -514;
static constexpr DISPID kDispidSecurityCtx = -5511;

static constexpr HRESULT kDispEUnknown_ax  = (HRESULT)0x80020006u;
static constexpr HRESULT kDispEMember_ax   = (HRESULT)0x80020003u;
static constexpr HRESULT kDispEType_ax     = (HRESULT)0x80020005u;

/* ================================================================== COM Interfaces (named namespace) */

struct IObjectSafety_ax : tt::IUnknown {
    virtual HRESULT WINAPI GetInterfaceSafetyOptions(const GUID &riid, DWORD *pdwSupported, DWORD *pdwEnabled) = 0;
    virtual HRESULT WINAPI SetInterfaceSafetyOptions(const GUID &riid, DWORD dwMask, DWORD dwEnabled) = 0;
};

struct IOleClientSite_ax : tt::IUnknown {
    virtual HRESULT WINAPI SaveObject() = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI GetContainer(void **ppContainer) = 0;
    virtual HRESULT WINAPI ShowObject() = 0;
    virtual HRESULT WINAPI OnShowWindow(BOOL fShow) = 0;
    virtual HRESULT WINAPI RequestNewObjectLayout() = 0;
};

struct IAdviseSink_ax : tt::IUnknown {
    virtual void WINAPI OnDataChange(void *pFormatetc, void *pStgmed) = 0;
    virtual void WINAPI OnViewChange(DWORD dwAspect, LONG lindex) = 0;
    virtual void WINAPI OnRename(void *pmk) = 0;
    virtual void WINAPI OnSave() = 0;
    virtual void WINAPI OnClose() = 0;
};

struct IAdviseSinkEx_ax : IAdviseSink_ax {
    virtual void WINAPI OnViewStatusChange(DWORD dwViewStatus) = 0;
};

struct IPropertyNotifySink_ax : tt::IUnknown {
    virtual HRESULT WINAPI OnChanged(DISPID dispID) = 0;
    virtual HRESULT WINAPI OnRequestEdit(DISPID dispID) = 0;
};

struct IOleWindow_ax : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
};

struct OLEINPLACEFRAMEINFO_ax {
    UINT cb;
    BOOL fMDIApp;
    HWND hwndFrame;
    void *haccel;
    UINT cAccelEntries;
};

struct IOleInPlaceSite_ax : IOleWindow_ax {
    virtual HRESULT WINAPI CanInPlaceActivate() = 0;
    virtual HRESULT WINAPI OnInPlaceActivate() = 0;
    virtual HRESULT WINAPI OnUIActivate() = 0;
    virtual HRESULT WINAPI GetWindowContext(void **ppFrame, void **ppDoc, RECT *lprcPosRect, RECT *lprcClipRect, OLEINPLACEFRAMEINFO_ax *lpFrameInfo) = 0;
    virtual HRESULT WINAPI Scroll(SIZE scrollExtant) = 0;
    virtual HRESULT WINAPI OnUIDeactivate(BOOL fUndoable) = 0;
    virtual HRESULT WINAPI OnInPlaceDeactivate() = 0;
    virtual HRESULT WINAPI DiscardUndoState() = 0;
    virtual HRESULT WINAPI DeactivateAndUndo() = 0;
    virtual HRESULT WINAPI OnPosRectChange(const RECT *lprcPosRect) = 0;
};

struct IOleInPlaceSiteEx_ax : IOleInPlaceSite_ax {
    virtual HRESULT WINAPI OnInPlaceActivateEx(BOOL *pfNoRedraw, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI OnInPlaceDeactivateEx(BOOL fNoRedraw) = 0;
    virtual HRESULT WINAPI RequestUIActivate() = 0;
};

struct IOleControlSite_ax : tt::IUnknown {
    virtual HRESULT WINAPI OnControlInfoChanged() = 0;
    virtual HRESULT WINAPI LockInPlaceActive(BOOL fLock) = 0;
    virtual HRESULT WINAPI GetExtendedControl(IDispatch **ppDisp) = 0;
    virtual HRESULT WINAPI TransformCoords(POINT *pPtlHimetric, void *pPtfContainer, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG *pMsg, DWORD grfModifiers) = 0;
    virtual HRESULT WINAPI OnFocus(BOOL fGotFocus) = 0;
    virtual HRESULT WINAPI ShowPropertyFrame() = 0;
};

struct IBindHost_ax : tt::IUnknown {
    virtual HRESULT WINAPI CreateMoniker(WCHAR *szName, void *pBC, void **ppmk, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI MonikerBindToStorage(void *pMk, void *pBC, void *pBSC, const GUID &riid, void **ppvObj) = 0;
    virtual HRESULT WINAPI MonikerBindToObject(void *pMk, void *pBC, void *pBSC, const GUID &riid, void **ppvObj) = 0;
};

struct IServiceProvider_ax : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppvObject) = 0;
};

struct IOleObject_ax : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(IOleClientSite_ax *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(IOleClientSite_ax **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *szContainerApp, const WCHAR *szContainerObj) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, void *pmk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI InitFromData(void *pDataObject, BOOL fCreation, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD dwReserved, void **ppDataObject) = 0;
    virtual HRESULT WINAPI DoVerb(LONG iVerb, MSG *lpmsg, IOleClientSite_ax *pActiveSite, LONG lindex, HWND hwndParent, const RECT *lprcPosRect) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **ppEnumOleVerb) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD dwFormOfType, WCHAR **pszUserType) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD dwDrawAspect, SIZE *psizel) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, SIZE *psizel) = 0;
    virtual HRESULT WINAPI Advise(IAdviseSink_ax *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD dwAspect, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *pLogpal) = 0;
};

struct IOleControl_ax : tt::IUnknown {
    virtual HRESULT WINAPI GetControlInfo(void *pCI) = 0;
    virtual HRESULT WINAPI OnMnemonic(MSG *pMsg) = 0;
    virtual HRESULT WINAPI OnAmbientPropertyChange(DISPID dispID) = 0;
    virtual HRESULT WINAPI FreezeEvents(BOOL bFreeze) = 0;
};

struct IOleInPlaceObject_ax : IOleWindow_ax {
    virtual HRESULT WINAPI InPlaceDeactivate() = 0;
    virtual HRESULT WINAPI UIDeactivate() = 0;
    virtual HRESULT WINAPI SetObjectRects(const RECT *lprcPosRect, const RECT *lprcClipRect) = 0;
    virtual HRESULT WINAPI ReactivateAndUndo() = 0;
};

struct QACONTAINER_ax {
    ULONG cbSize;
    IOleClientSite_ax *pClientSite;
    IAdviseSinkEx_ax *pAdviseSink;
    IPropertyNotifySink_ax *pPropertyNotifySink;
    tt::IUnknown *pUnkEventSink;
    DWORD dwAmbientFlags;
    DWORD colorFore;
    DWORD colorBack;
    void *pFont;
    void *pUndoMgr;
    DWORD dwAppearance;
    LONG lcid;
    void *hpal;
    IBindHost_ax *pBindHost;
    IOleControlSite_ax *pOleControlSite;
    IServiceProvider_ax *pServiceProvider;
};

struct QACONTROL_ax {
    ULONG cbSize;
    DWORD dwMiscStatus;
    DWORD dwViewStatus;
    DWORD dwEventCookie;
    DWORD dwPropNotifyCookie;
    DWORD dwPointerActivationPolicy;
};

struct IQuickActivate_ax : tt::IUnknown {
    virtual HRESULT WINAPI QuickActivate(QACONTAINER_ax *pQaContainer, QACONTROL_ax *pQaControl) = 0;
    virtual HRESULT WINAPI SetContentExtent(SIZE *pSizel) = 0;
    virtual HRESULT WINAPI GetContentExtent(SIZE *pSizel) = 0;
};

struct IViewObject_ax : tt::IUnknown {
    virtual HRESULT WINAPI Draw(DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, void *, ULONG_PTR) = 0;
    virtual HRESULT WINAPI GetColorSet(DWORD, LONG, void *, void *, HDC, void **) = 0;
    virtual HRESULT WINAPI Freeze(DWORD, LONG, void *, DWORD *) = 0;
    virtual HRESULT WINAPI Unfreeze(DWORD) = 0;
    virtual HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, IAdviseSink_ax *pAdvSink) = 0;
    virtual HRESULT WINAPI GetAdvise(DWORD *pAspects, DWORD *pAdvf, IAdviseSink_ax **ppAdvSink) = 0;
};

struct IViewObject2_ax : IViewObject_ax {
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, LONG lindex, void *ptd, SIZE *lpsizel) = 0;
};

struct IViewObjectEx_ax : IViewObject2_ax {
    virtual HRESULT WINAPI GetRect(DWORD dwAspect, RECT *pRect) = 0;
    virtual HRESULT WINAPI GetViewStatus(DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI QueryHitPoint(DWORD, const RECT *, POINT, LONG, DWORD *) = 0;
    virtual HRESULT WINAPI QueryHitRect(DWORD, const RECT *, const RECT *, LONG, DWORD *) = 0;
    virtual HRESULT WINAPI GetNaturalExtent(DWORD, LONG, void *, HDC, void *, SIZE *) = 0;
};

struct IPropertyBag_ax : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *pszPropName, VARIANT *pVar, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *pszPropName, VARIANT *pVar) = 0;
};

struct IPropertyBag2_ax : tt::IUnknown {
    virtual HRESULT WINAPI Read(ULONG cProperties, void *pPropBag, void *pErrLog, VARIANT *pvarValue, HRESULT *phrError) = 0;
    virtual HRESULT WINAPI Write(ULONG cProperties, void *pPropBag, VARIANT *pvarValue) = 0;
    virtual HRESULT WINAPI CountProperties(ULONG *pcProperties) = 0;
    virtual HRESULT WINAPI GetPropertyInfo(ULONG iProperty, ULONG cProperties, void *pPropBag, ULONG *pcProperties) = 0;
    virtual HRESULT WINAPI LoadObject(const WCHAR *pstrName, DWORD dwHint, tt::IUnknown *pUnkObject, void *pErrLog) = 0;
};

struct IPersistPropertyBag_ax : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI Load(IPropertyBag_ax *pPropBag, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Save(IPropertyBag_ax *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties) = 0;
};

struct IPersistStreamInit_ax : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(void *pStm) = 0;
    virtual HRESULT WINAPI Save(void *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(ULONGLONG *pCbSize) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
};

struct IProvideClassInfo_ax : tt::IUnknown {
    virtual HRESULT WINAPI GetClassInfo(::ITypeInfo **ppTI) = 0;
};

struct IConnectionPoint_ax : tt::IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *pIID) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(void **ppEnum) = 0;
};

struct IConnectionPointContainer_ax : tt::IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_ax **ppCP) = 0;
};

struct IDispatchEx_ax : IDispatch {
    virtual HRESULT WINAPI GetDispID(BSTR bstrName, DWORD grfdex, DISPID *pid) = 0;
    virtual HRESULT WINAPI InvokeEx(DISPID id, LCID lcid, WORD wFlags, DISPPARAMS *pdp,
                                    VARIANT *pvarRes, EXCEPINFO *pei, void *pspCaller) = 0;
    virtual HRESULT WINAPI DeleteMemberByName(BSTR bstrName, DWORD grfdex) = 0;
    virtual HRESULT WINAPI DeleteMemberByDispID(DISPID id) = 0;
    virtual HRESULT WINAPI GetMemberProperties(DISPID id, DWORD grfdexFetch, DWORD *pgrfdex) = 0;
    virtual HRESULT WINAPI GetMemberName(DISPID id, BSTR *pbstrName) = 0;
    virtual HRESULT WINAPI GetNextDispID(DWORD grfdex, DISPID id, DISPID *pid) = 0;
    virtual HRESULT WINAPI GetNameSpaceParent(tt::IUnknown **ppunk) = 0;
};

/* Minimal dummy IOleInPlaceFrame for GetWindowContext */
struct IOleInPlaceFrame_min : IOleWindow_ax {
    virtual HRESULT WINAPI GetBorder(RECT *) = 0;
    virtual HRESULT WINAPI RequestBorderSpace(const RECT *) = 0;
    virtual HRESULT WINAPI SetBorderSpace(const RECT *) = 0;
    virtual HRESULT WINAPI SetActiveObject(void *, const WCHAR *) = 0;
    virtual HRESULT WINAPI InsertMenus(void *, void *) = 0;
    virtual HRESULT WINAPI SetMenu(void *, void *, HWND) = 0;
    virtual HRESULT WINAPI RemoveMenus(void *) = 0;
    virtual HRESULT WINAPI SetStatusText(const WCHAR *) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(MSG *, WORD) = 0;
};

class AxDummyInPlaceFrame final : public IOleInPlaceFrame_min {
    LONG refs_ = 1;
    HWND hwnd_ = nullptr;
public:
    explicit AxDummyInPlaceFrame(HWND h) : hwnd_(h) {}
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IOleWindow_ax ||
            giid == IID_IOleInPlaceUIWindow_ax || giid == IID_IOleInPlaceFrame_ax)
            return tt::com_publish(ppv, static_cast<IOleInPlaceFrame_min *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI GetWindow(HWND *p) override { return tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), hwnd_) ? S_OK : E_POINTER; }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return S_OK; }
    HRESULT WINAPI GetBorder(RECT *r) override { if (r) (void)tt_poke_zero(r, sizeof(RECT)); return S_OK; }
    HRESULT WINAPI RequestBorderSpace(const RECT *) override { return S_OK; }
    HRESULT WINAPI SetBorderSpace(const RECT *) override { return S_OK; }
    HRESULT WINAPI SetActiveObject(void *, const WCHAR *) override { return S_OK; }
    HRESULT WINAPI InsertMenus(void *, void *) override { return S_OK; }
    HRESULT WINAPI SetMenu(void *, void *, HWND) override { return S_OK; }
    HRESULT WINAPI RemoveMenus(void *) override { return S_OK; }
    HRESULT WINAPI SetStatusText(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI EnableModeless(BOOL) override { return S_OK; }
    HRESULT WINAPI TranslateAccelerator(MSG *, WORD) override { return S_FALSE; }
};

template <class T>
static inline void ax_safe_release(T *&p)
{
    if (!p) return;
    T *tmp = p;
    p = nullptr;
    if (tt_probe_com_iface(tmp, 3, true)) {
        tt::AppCall app;
        tmp->Release();
    }
}

template <class Obj, class Out>
static inline HRESULT ax_qi_safe(Obj *p, const GUID &iid, Out **out)
{
    GUID g = iid;
    void *res = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = p->QueryInterface(g, &res); }
    *out = static_cast<Out *>(res);
    return hr;
}

/* ================================================================== CLSID Parsing */

static bool parse_clsid_attr(const std::u16string &raw, GUID *out)
{
    size_t a = 0, b = raw.size();
    while (a < b && (raw[a] == u' ' || raw[a] == u'\t')) a++;
    while (b > a && (raw[b - 1] == u' ' || raw[b - 1] == u'\t')) b--;
    std::u16string s = raw.substr(a, b - a);
    if (s.size() < 6 || !tt_u16_ascii_ieq(s.substr(0, 6), "clsid:")) return false;
    std::u16string g = s.substr(6);
    if (g.empty()) return false;
    if (g.front() != u'{') g = u"{" + g + u"}";

    using cfs_fn = HRESULT (WINAPI *)(const WCHAR *, GUID *);
    static void *cfs_slot_ = nullptr;
    auto cfs = reinterpret_cast<cfs_fn>(tt_cached_builtin(&cfs_slot_, "ole32", "CLSIDFromString"));
    if (!cfs) return false;
    return cfs(reinterpret_cast<const WCHAR *>(g.c_str()), out) >= 0;
}

/* ================================================================== IPropertyBag / IPropertyBag2 */

class AxPropertyBag final : public IPropertyBag_ax {
    LONG refs_ = 1;
    std::vector<ActiveXParam> params_;

    struct Bag2Sub final : IPropertyBag2_ax {
        AxPropertyBag *b_;
        explicit Bag2Sub(AxPropertyBag *b) : b_(b) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return b_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return b_->AddRef(); }
        ULONG WINAPI Release() override { return b_->Release(); }
        HRESULT WINAPI Read(ULONG, void *, void *, VARIANT *, HRESULT *) override { return E_NOTIMPL; }
        HRESULT WINAPI Write(ULONG, void *, VARIANT *) override { return E_NOTIMPL; }
        HRESULT WINAPI CountProperties(ULONG *pc) override
        {
            return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pc), (ULONG)b_->params_.size()) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI GetPropertyInfo(ULONG, ULONG, void *, ULONG *pc) override
        {
            if (pc) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pc), 0u);
            return E_NOTIMPL;
        }
        HRESULT WINAPI LoadObject(const WCHAR *, DWORD, tt::IUnknown *, void *) override { return E_NOTIMPL; }
    } bag2_{ this };

    static bool eq_ci(const std::u16string &a, const std::u16string &b)
    {
        if (a.size() != b.size()) return false;
        for (size_t i = 0; i < a.size(); i++) {
            char16_t ca = a[i], cb = b[i];
            if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
            if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
            if (ca != cb) return false;
        }
        return true;
    }

public:
    explicit AxPropertyBag(std::vector<ActiveXParam> params) : params_(std::move(params)) {}

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IPropertyBag_ax)
            return tt::com_publish(ppv, static_cast<IPropertyBag_ax *>(this), this);
        if (giid == IID_IPropertyBag2_ax)
            return tt::com_publish(ppv, static_cast<IPropertyBag2_ax *>(&bag2_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) TT_COM_DELETE_THIS(); return (ULONG)r; }

    HRESULT WINAPI Read(const WCHAR *pszPropName, VARIANT *pVar, void *) override
    {
        if (!pszPropName || !pVar || !tt_mem_writable(pVar, sizeof(VARIANT))) return E_POINTER;
        VARTYPE want_vt = VT_EMPTY;
        if (!tt_probe_peek_copy(&want_vt, &pVar->vt, sizeof(want_vt))) return E_POINTER;
        std::u16string nm;
        bool oom = false;
        if (!tt_peek_guest_wstr(pszPropName, nm, false, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        const ActiveXParam *found = nullptr;
        for (const auto &pr : params_) {
            if (eq_ci(pr.name, nm)) { found = &pr; break; }
        }
        if (!found) return E_INVALIDARG; /* Must NOT modify *pVar when missing */

        BSTR b = tt_alloc_bstr(found->value);
        if (!b) return E_OUTOFMEMORY;

        if (want_vt == VT_EMPTY || want_vt == VT_BSTR) {
            VARIANT out_v{};
            tt_VariantInit(&out_v);
            out_v.vt = VT_BSTR;
            out_v.bstrVal = b;
            if (!tt_probe_poke_copy(pVar, &out_v, sizeof(out_v))) {
                tt_SysFreeString(b);
                return E_POINTER;
            }
            return S_OK;
        }

        VARIANT src{}, dst{};
        tt_VariantInit(&src);
        tt_VariantInit(&dst);
        src.vt = VT_BSTR;
        src.bstrVal = b;

        using vct_fn = HRESULT (WINAPI *)(VARIANT *, const VARIANT *, USHORT, VARTYPE);
        static void *vct_slot_ = nullptr;
        auto vct = reinterpret_cast<vct_fn>(tt_cached_builtin(&vct_slot_, "oleaut32", "VariantChangeType"));
        HRESULT hr = vct ? vct(&dst, &src, 0, want_vt) : kDispEType_ax;
        tt_VariantClear(&src);
        if (hr < 0) {
            tt_VariantClear(&dst);
            return kDispEType_ax; /* Must NOT modify *pVar on type mismatch */
        }
        if (!tt_probe_poke_copy(pVar, &dst, sizeof(dst))) {
            tt_VariantClear(&dst);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI Write(const WCHAR *, VARIANT *) override { return E_NOTIMPL; }
};

/* ================================================================== Generic 64-slot COM Interface Wrapper */

struct AxWrappedIface {
    void **lpVtbl;         /* offset 0 */
    tt::IUnknown *inner;   /* offset sizeof(void*) */
    tt::IUnknown *outer;
    LONG refs;
};
static_assert(offsetof(AxWrappedIface, inner) == sizeof(void *), "AxWrappedIface::inner offset mismatch");

static HRESULT WINAPI ax_wrap_qi(AxWrappedIface *self, const GUID &riid, void **ppv)
{
    HRESULT err = E_NOINTERFACE;
    GUID giid{};
    if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
    if (!self || !self->outer) return E_NOINTERFACE;
    return self->outer->QueryInterface(giid, ppv);
}

static ULONG WINAPI ax_wrap_addref(AxWrappedIface *self)
{
    return (ULONG)__atomic_add_fetch(&self->refs, 1, __ATOMIC_ACQ_REL);
}

static ULONG WINAPI ax_wrap_release(AxWrappedIface *self)
{
    LONG r = __atomic_sub_fetch(&self->refs, 1, __ATOMIC_ACQ_REL);
    if (r == 0) {
        tt::IUnknown *in = self->inner;
        tt::IUnknown *ou = self->outer;
        delete self;
        if (in && tt_probe_com_iface(in, 3, true)) { tt::AppCall app; in->Release(); }
        if (ou) ou->Release();
    }
    return (ULONG)r;
}

/* Tail-call thunks preserving all registers, floats, XMMs, and stack alignment on both x64 & i386. */
#if defined(__x86_64__)
#define AX_WRAP_THUNK(N) \
    extern "C" void tt_ax_wrap_thunk_##N(); \
    __asm__( \
        ".pushsection .text\n" \
        ".align 16\n" \
        "tt_ax_wrap_thunk_" #N ":\n" \
        "movq 8(%rcx), %rcx\n" \
        "movq (%rcx), %rax\n" \
        "jmpq *" #N "*8(%rax)\n" \
        ".popsection\n" \
    );
#else
#define AX_WRAP_THUNK(N) \
    extern "C" void tt_ax_wrap_thunk_##N(); \
    __asm__( \
        ".pushsection .text\n" \
        ".align 16\n" \
        "tt_ax_wrap_thunk_" #N ":\n" \
        "movl 4(%esp), %eax\n" \
        "movl 4(%eax), %eax\n" \
        "movl %eax, 4(%esp)\n" \
        "movl (%eax), %eax\n" \
        "jmpl *" #N "*4(%eax)\n" \
        ".popsection\n" \
    );
#endif

AX_WRAP_THUNK(3)  AX_WRAP_THUNK(4)  AX_WRAP_THUNK(5)  AX_WRAP_THUNK(6)  AX_WRAP_THUNK(7)
AX_WRAP_THUNK(8)  AX_WRAP_THUNK(9)  AX_WRAP_THUNK(10) AX_WRAP_THUNK(11) AX_WRAP_THUNK(12)
AX_WRAP_THUNK(13) AX_WRAP_THUNK(14) AX_WRAP_THUNK(15) AX_WRAP_THUNK(16) AX_WRAP_THUNK(17)
AX_WRAP_THUNK(18) AX_WRAP_THUNK(19) AX_WRAP_THUNK(20) AX_WRAP_THUNK(21) AX_WRAP_THUNK(22)
AX_WRAP_THUNK(23) AX_WRAP_THUNK(24) AX_WRAP_THUNK(25) AX_WRAP_THUNK(26) AX_WRAP_THUNK(27)
AX_WRAP_THUNK(28) AX_WRAP_THUNK(29) AX_WRAP_THUNK(30) AX_WRAP_THUNK(31) AX_WRAP_THUNK(32)
AX_WRAP_THUNK(33) AX_WRAP_THUNK(34) AX_WRAP_THUNK(35) AX_WRAP_THUNK(36) AX_WRAP_THUNK(37)
AX_WRAP_THUNK(38) AX_WRAP_THUNK(39) AX_WRAP_THUNK(40) AX_WRAP_THUNK(41) AX_WRAP_THUNK(42)
AX_WRAP_THUNK(43) AX_WRAP_THUNK(44) AX_WRAP_THUNK(45) AX_WRAP_THUNK(46) AX_WRAP_THUNK(47)
AX_WRAP_THUNK(48) AX_WRAP_THUNK(49) AX_WRAP_THUNK(50) AX_WRAP_THUNK(51) AX_WRAP_THUNK(52)
AX_WRAP_THUNK(53) AX_WRAP_THUNK(54) AX_WRAP_THUNK(55) AX_WRAP_THUNK(56) AX_WRAP_THUNK(57)
AX_WRAP_THUNK(58) AX_WRAP_THUNK(59) AX_WRAP_THUNK(60) AX_WRAP_THUNK(61) AX_WRAP_THUNK(62)
AX_WRAP_THUNK(63)

#undef AX_WRAP_THUNK

static void *g_ax_wrap_vtbl[64] = {
    reinterpret_cast<void *>(&ax_wrap_qi),
    reinterpret_cast<void *>(&ax_wrap_addref),
    reinterpret_cast<void *>(&ax_wrap_release),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_3),  reinterpret_cast<void *>(&tt_ax_wrap_thunk_4),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_5),  reinterpret_cast<void *>(&tt_ax_wrap_thunk_6),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_7),  reinterpret_cast<void *>(&tt_ax_wrap_thunk_8),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_9),  reinterpret_cast<void *>(&tt_ax_wrap_thunk_10),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_11), reinterpret_cast<void *>(&tt_ax_wrap_thunk_12),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_13), reinterpret_cast<void *>(&tt_ax_wrap_thunk_14),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_15), reinterpret_cast<void *>(&tt_ax_wrap_thunk_16),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_17), reinterpret_cast<void *>(&tt_ax_wrap_thunk_18),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_19), reinterpret_cast<void *>(&tt_ax_wrap_thunk_20),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_21), reinterpret_cast<void *>(&tt_ax_wrap_thunk_22),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_23), reinterpret_cast<void *>(&tt_ax_wrap_thunk_24),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_25), reinterpret_cast<void *>(&tt_ax_wrap_thunk_26),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_27), reinterpret_cast<void *>(&tt_ax_wrap_thunk_28),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_29), reinterpret_cast<void *>(&tt_ax_wrap_thunk_30),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_31), reinterpret_cast<void *>(&tt_ax_wrap_thunk_32),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_33), reinterpret_cast<void *>(&tt_ax_wrap_thunk_34),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_35), reinterpret_cast<void *>(&tt_ax_wrap_thunk_36),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_37), reinterpret_cast<void *>(&tt_ax_wrap_thunk_38),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_39), reinterpret_cast<void *>(&tt_ax_wrap_thunk_40),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_41), reinterpret_cast<void *>(&tt_ax_wrap_thunk_42),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_43), reinterpret_cast<void *>(&tt_ax_wrap_thunk_44),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_45), reinterpret_cast<void *>(&tt_ax_wrap_thunk_46),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_47), reinterpret_cast<void *>(&tt_ax_wrap_thunk_48),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_49), reinterpret_cast<void *>(&tt_ax_wrap_thunk_50),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_51), reinterpret_cast<void *>(&tt_ax_wrap_thunk_52),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_53), reinterpret_cast<void *>(&tt_ax_wrap_thunk_54),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_55), reinterpret_cast<void *>(&tt_ax_wrap_thunk_56),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_57), reinterpret_cast<void *>(&tt_ax_wrap_thunk_58),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_59), reinterpret_cast<void *>(&tt_ax_wrap_thunk_60),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_61), reinterpret_cast<void *>(&tt_ax_wrap_thunk_62),
    reinterpret_cast<void *>(&tt_ax_wrap_thunk_63),
};

/* ================================================================== ActiveX Event Sink */

class AxEventSink final : public IDispatch {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    GUID source_iid_{};
    std::unordered_map<DISPID, tt::ComBox<IDispatch>> handlers_;

    ~AxEventSink()
    {
        pthread_mutex_destroy(&mu_);
    }

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AxEventSink *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->handlers_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->handlers_.empty()) {
                auto it = self->handlers_.begin();
                tt::ComBoxNode<IDispatch> *n = it->second.detach();
                self->handlers_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            retry.end();
        }
        delete self;
    }

public:
    explicit AxEventSink(const GUID &src_iid) : source_iid_(src_iid) {}

    void set_handler(DISPID id, IDispatch *h)
    {
        auto box = tt::ComBox<IDispatch>::retain(h);
        tt::ComBox<IDispatch> old;
        {
            tt::SysvScopedLock l(mu_);
            auto it = handlers_.find(id);
            if (it != handlers_.end()) {
                old = std::move(it->second);
                it->second = std::move(box);
            } else if (tt::try_hash_insert_probe(handlers_)) {
                handlers_.emplace(id, std::move(box));
            } else {
                old = std::move(box);
            }
        }
    }

    void clear_handlers()
    {
        std::unordered_map<DISPID, tt::ComBox<IDispatch>> old;
        {
            tt::SysvScopedLock l(mu_);
            old.swap(handlers_);
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IDispatch_ax || giid == source_iid_)
            return tt::com_publish(ppv, static_cast<IDispatch *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this)); return (ULONG)r; }
    HRESULT WINAPI GetTypeInfoCount(UINT *p) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), 0u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **p) override { if (p) (void)tt::com_clear(p); return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown_ax; }
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID lcid, WORD, DISPPARAMS *dp,
                          VARIANT *res, EXCEPINFO *ei, UINT *arg_err) override
    {
        if (res && !tt_poke_zero(res, sizeof(VARIANT))) return E_POINTER;
        tt::ComBox<IDispatch> tmp;
        {
            tt::SysvScopedLock l(mu_);
            auto it = handlers_.find(id);
            if (it != handlers_.end()) tmp = it->second;
        }
        tt::ComBoxPin<IDispatch> cb(std::move(tmp));
        IDispatch *d = cb.get();
        if (!d || !tt_probe_com_iface(d, 7, true)) return S_OK;

        DISPPARAMS empty{};
        DISPPARAMS *use_dp = (dp && tt_mem_readable(dp, sizeof(DISPPARAMS))) ? dp : &empty;
        GUID iid_null{};
        HRESULT hr;
        {
            tt::AppCall app;
            hr = d->Invoke(0, iid_null, lcid, 1 /* DISPATCH_METHOD */, use_dp, res, ei, arg_err);
        }
        return hr;
    }
};

/* ================================================================== Plugin Site (IOleClientSite + all sub-ifaces) */

class ActiveXHostImpl;

class AxPluginSite final : public IOleClientSite_ax {
    LONG refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IMshtmlDocumentHost *doc_host_ = nullptr; /* weak non-owning, cleared on close() */
    std::weak_ptr<ActiveXHostImpl> owner_;    /* safe weak_ptr, cleared on close() */
    RECT pos_rect_{ 0, 0, 300, 200 };
    bool ip_activated_ = false;
    bool ui_active_ = false;
    LONG ready_state_ = 4;

    IMshtmlDocumentHost *lock_doc()
    {
        tt::SysvScopedLock l(mu_);
        if (!doc_host_ || !doc_host_->host_try_addref()) return nullptr;
        return doc_host_;
    }

    struct AdviseSub final : IAdviseSinkEx_ax {
        AxPluginSite *s_; explicit AdviseSub(AxPluginSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        void WINAPI OnDataChange(void *, void *) override {}
        void WINAPI OnViewChange(DWORD, LONG) override {}
        void WINAPI OnRename(void *) override {}
        void WINAPI OnSave() override {}
        void WINAPI OnClose() override {}
        void WINAPI OnViewStatusChange(DWORD) override {}
    };

    struct PropNotifSub final : IPropertyNotifySink_ax {
        AxPluginSite *s_; explicit PropNotifSub(AxPluginSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI OnChanged(DISPID dispID) override
        {
            if (dispID == kDispidReadyState) s_->refresh_readystate_from_owner();
            return S_OK;
        }
        HRESULT WINAPI OnRequestEdit(DISPID) override { return S_OK; }
    };

    struct AmbientDispSub final : IDispatch {
        AxPluginSite *s_; explicit AmbientDispSub(AxPluginSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI GetTypeInfoCount(UINT *p) override { return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), 0u) ? S_OK : E_POINTER; }
        HRESULT WINAPI GetTypeInfo(UINT, LCID, ::ITypeInfo **p) override { if (p) (void)tt::com_clear(p); return E_NOTIMPL; }
        HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return kDispEUnknown_ax; }
        HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *res, EXCEPINFO *, UINT *) override
        {
            if (!res || !tt_poke_zero(res, sizeof(VARIANT))) return E_POINTER;
            switch (id) {
            case -709 /* DISPID_AMBIENT_USERMODE */:
            case -714 /* DISPID_AMBIENT_SUPPORTSMNEMONICS */:
            case -706 /* DISPID_AMBIENT_MESSAGEREFLECT */:
                return (tt_probe_poke_u16(&res->vt, (uint16_t)VT_BOOL) &&
                        tt_probe_poke_u16(&res->boolVal, (uint16_t)VARIANT_TRUE)) ? S_OK : E_POINTER;
            case -708 /* DISPID_AMBIENT_SHOWHATCHING */:
            case -711 /* DISPID_AMBIENT_SHOWGRABHANDLES */:
            case -713 /* DISPID_AMBIENT_DISPLAYASDEFAULT */:
                return (tt_probe_poke_u16(&res->vt, (uint16_t)VT_BOOL) &&
                        tt_probe_poke_u16(&res->boolVal, (uint16_t)VARIANT_FALSE)) ? S_OK : E_POINTER;
            case -716 /* DISPID_AMBIENT_APPEARANCE */:
                return (tt_probe_poke_u16(&res->vt, (uint16_t)VT_I2) &&
                        tt_probe_poke_u16(&res->iVal, 0u)) ? S_OK : E_POINTER;
            case -705 /* DISPID_AMBIENT_LOCALEID */:
                return (tt_probe_poke_u16(&res->vt, (uint16_t)VT_I4) &&
                        tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&res->lVal), 0x0409u)) ? S_OK : E_POINTER;
            default:
                return kDispEMember_ax;
            }
        }
    };

    struct InPlaceSiteSub final : IOleInPlaceSiteEx_ax {
        AxPluginSite *s_; explicit InPlaceSiteSub(AxPluginSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI GetWindow(HWND *phwnd) override
        {
            if (!phwnd || !tt::com_clear(phwnd)) return E_POINTER;
            HWND hwnd = nullptr;
            if (auto *h = s_->lock_doc()) {
                hwnd = h->host_get_doc_hwnd();
                h->host_release_inner();
            }
            return tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), hwnd) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return S_OK; }
        HRESULT WINAPI CanInPlaceActivate() override { return S_OK; }
        HRESULT WINAPI OnInPlaceActivate() override { return S_OK; }
        HRESULT WINAPI OnUIActivate() override
        {
            { tt::ScopedLock l(s_->mu_); s_->ui_active_ = true; }
            return S_OK;
        }
        HRESULT WINAPI GetWindowContext(void **ppFrame, void **ppDoc, RECT *lprcPosRect, RECT *lprcClipRect, OLEINPLACEFRAMEINFO_ax *lpFrameInfo) override
        {
            tt::CallRefs self_ref;
            s_->AddRef();
            self_ref.hold(s_, [](void *p) { static_cast<AxPluginSite *>(p)->Release(); });
            HWND h = nullptr;
            if (auto *dh = s_->lock_doc()) {
                tt::UnwindUndo dh_u(dh, [](void *p) { static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
                struct GwcStage { GUID iid; void *cwin; HWND h; };
                auto *st = static_cast<GwcStage *>(tt_heap_alloc(sizeof(GwcStage), true));
                if (!st) { dh_u.end(); dh->host_release_inner(); return E_OUTOFMEMORY; }
                tt::UnwindUndo st_u(st, tt_heap_free);
                st->iid = IID_IOleInPlaceSite_ax;
                if (dh->host_get_client_site(st->iid, &st->cwin) >= 0 && st->cwin) {
                    auto *cwin = static_cast<IOleWindow_ax *>(st->cwin);
                    tt::UnwindUndo cw_u(cwin, [](void *p) { auto *u = static_cast<IOleWindow_ax *>(p); ax_safe_release(u); });
                    if (tt_probe_com_iface(cwin, 5, true)) {
                        tt::AppCall app;
                        cwin->GetWindow(&st->h);
                    }
                    h = st->h;
                    cw_u.end();
                    ax_safe_release(cwin);
                }
                st_u.end();
                tt_heap_free(st);
                if (!h) h = dh->host_get_doc_hwnd();
                dh_u.end();
                dh->host_release_inner();
            }
            AxDummyInPlaceFrame *frame = nullptr, *doc = nullptr;
            if (ppFrame) {
                frame = new (std::nothrow) AxDummyInPlaceFrame(h);
                if (!frame) return E_OUTOFMEMORY;
            }
            if (ppDoc) {
                doc = new (std::nothrow) AxDummyInPlaceFrame(h);
                if (!doc) { if (frame) frame->Release(); return E_OUTOFMEMORY; }
            }
            RECT r{};
            { tt::SysvScopedLock l(s_->mu_); r = s_->pos_rect_; }
            bool ok = true;
            if (ppFrame && !tt::com_poke_ptr_ms(ppFrame, frame)) ok = false;
            if (ok && ppDoc && !tt::com_poke_ptr_ms(ppDoc, doc)) ok = false;
            if (ok && lprcPosRect && !tt_probe_poke_copy(lprcPosRect, &r, sizeof r)) ok = false;
            if (ok && lprcClipRect && !tt_probe_poke_copy(lprcClipRect, &r, sizeof r)) ok = false;
            if (ok && lpFrameInfo) {
                OLEINPLACEFRAMEINFO_ax fi{};
                fi.cb = sizeof(OLEINPLACEFRAMEINFO_ax);
                fi.hwndFrame = h;
                if (!tt_probe_poke_copy(lpFrameInfo, &fi, sizeof fi)) ok = false;
            }
            if (!ok) {
                if (ppFrame) (void)tt::com_clear(ppFrame);
                if (ppDoc) (void)tt::com_clear(ppDoc);
                if (frame) frame->Release();
                if (doc) doc->Release();
                return E_POINTER;
            }
            return S_OK;
        }
        HRESULT WINAPI Scroll(SIZE) override { return S_OK; }
        HRESULT WINAPI OnUIDeactivate(BOOL) override
        {
            { tt::ScopedLock l(s_->mu_); s_->ui_active_ = false; }
            return S_OK;
        }
        HRESULT WINAPI OnInPlaceDeactivate() override { return S_OK; }
        HRESULT WINAPI DiscardUndoState() override { return S_OK; }
        HRESULT WINAPI DeactivateAndUndo() override { return S_OK; }
        HRESULT WINAPI OnPosRectChange(const RECT *r) override
        {
            RECT tmp{};
            if (r && tt_probe_peek_copy(&tmp, r, sizeof(tmp))) {
                tt::SysvScopedLock l(s_->mu_);
                s_->pos_rect_ = tmp;
            }
            return S_OK;
        }
        HRESULT WINAPI OnInPlaceActivateEx(BOOL *pfNoRedraw, DWORD) override
        {
            bool first = false;
            {
                tt::SysvScopedLock l(s_->mu_);
                if (!s_->ip_activated_) { s_->ip_activated_ = true; first = true; }
            }
            if (!first) return S_OK;
            if (pfNoRedraw) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(pfNoRedraw), 0u);
            s_->query_owner_inplace_window();
            return S_OK;
        }
        HRESULT WINAPI OnInPlaceDeactivateEx(BOOL) override { return S_OK; }
        HRESULT WINAPI RequestUIActivate() override { return S_OK; }
    };

    struct CtrlSiteSub final : IOleControlSite_ax {
        AxPluginSite *s_; explicit CtrlSiteSub(AxPluginSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI OnControlInfoChanged() override { return S_OK; }
        HRESULT WINAPI LockInPlaceActive(BOOL) override { return S_OK; }
        HRESULT WINAPI GetExtendedControl(IDispatch **p) override { if (p) (void)tt::com_clear(p); return E_NOTIMPL; }
        HRESULT WINAPI TransformCoords(POINT *, void *, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI TranslateAccelerator(MSG *, DWORD) override { return S_FALSE; }
        HRESULT WINAPI OnFocus(BOOL) override { return S_OK; }
        HRESULT WINAPI ShowPropertyFrame() override { return E_NOTIMPL; }
    };

    struct BindHostSub final : IBindHost_ax {
        AxPluginSite *s_; explicit BindHostSub(AxPluginSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI CreateMoniker(WCHAR *szName, void *, void **ppmk, DWORD) override
        {
            if (!tt::com_clear(ppmk)) return E_POINTER;
            void *base_mk = nullptr;
            if (auto *h = s_->lock_doc()) {
                tt::UnwindUndo h_u(h, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
                h->host_get_cur_moniker(&base_mk);
                h_u.end();
                h->host_release_inner();
            }
            tt::UnwindUndo mk_u(base_mk, [](void *p) {
                if (p) { auto *u = static_cast<tt::IUnknown *>(p); ax_safe_release(u); }
            });
            using cum_fn = HRESULT (WINAPI *)(void *, const WCHAR *, void **);
            static void *cum_slot_ = nullptr;
            auto cum = reinterpret_cast<cum_fn>(tt_cached_builtin(&cum_slot_, "urlmon", "CreateURLMoniker"));
            HRESULT hr = cum ? cum(base_mk, szName, ppmk) : E_FAIL;
            mk_u.end();
            if (base_mk) {
                auto *u = static_cast<tt::IUnknown *>(base_mk);
                ax_safe_release(u);
            }
            return hr;
        }
        HRESULT WINAPI MonikerBindToStorage(void *, void *, void *, const GUID &, void **p) override
        {
            if (p) (void)tt::com_clear(p);
            return E_NOTIMPL;
        }
        HRESULT WINAPI MonikerBindToObject(void *, void *, void *, const GUID &, void **p) override
        {
            if (p) (void)tt::com_clear(p);
            return E_NOTIMPL;
        }
    };

    struct SpSub final : IServiceProvider_ax {
        AxPluginSite *s_; explicit SpSub(AxPluginSite *s) : s_(s) {}
        HRESULT WINAPI QueryInterface(const GUID &r, void **p) override { return s_->QueryInterface(r, p); }
        ULONG WINAPI AddRef() override { return s_->AddRef(); }
        ULONG WINAPI Release() override { return s_->Release(); }
        HRESULT WINAPI QueryService(const GUID &svc, const GUID &riid, void **ppv) override
        {
            HRESULT err = E_NOINTERFACE;
            GUID giid{}, gsvc{};
            if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
            if (!tt_probe_read_guid(tt_refiid_ptr(svc), &gsvc)) return E_POINTER;
            if (gsvc == IID_IBindHost_ax) return s_->QueryInterface(giid, ppv);
            auto *h = s_->lock_doc();
            if (!h) return E_NOINTERFACE;
            tt::UnwindUndo h_u(h, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
            HRESULT hr = E_NOINTERFACE;
            if (gsvc == IID_IHTMLWindow2_ax) {
                void *win = nullptr;
                hr = h->host_get_parent_window(&win);
                if (hr >= 0 && win) {
                    hr = static_cast<tt::IUnknown *>(win)->QueryInterface(giid, ppv);
                    static_cast<tt::IUnknown *>(win)->Release();
                }
            } else {
                struct SpStage { GUID iid_sp; void *csp; GUID gsvc; GUID giid; };
                auto *st = static_cast<SpStage *>(tt_heap_alloc(sizeof(SpStage), true));
                if (!st) { h_u.end(); h->host_release_inner(); return E_OUTOFMEMORY; }
                tt::UnwindUndo st_u(st, tt_heap_free);
                st->iid_sp = IID_IServiceProvider_ax;
                st->gsvc = gsvc;
                st->giid = giid;
                if (h->host_get_client_site(st->iid_sp, &st->csp) >= 0 && st->csp) {
                    auto *csp = static_cast<IServiceProvider_ax *>(st->csp);
                    tt::UnwindUndo csp_u(csp, [](void *p) { auto *u = static_cast<IServiceProvider_ax *>(p); ax_safe_release(u); });
                    if (tt_probe_com_iface(csp, 4, true)) {
                        tt::AppCall app;
                        hr = csp->QueryService(st->gsvc, st->giid, ppv);
                    }
                    csp_u.end();
                    ax_safe_release(csp);
                }
                st_u.end();
                tt_heap_free(st);
                if (hr < 0) hr = h->host_query_service(gsvc, giid, ppv);
            }
            h_u.end();
            h->host_release_inner();
            return hr;
        }
    };

    AdviseSub      advise_{ this };
    PropNotifSub   prop_notif_{ this };
    AmbientDispSub ambient_{ this };
    InPlaceSiteSub inplace_{ this };
    CtrlSiteSub    ctrl_site_{ this };
    BindHostSub    bind_host_{ this };
    SpSub          sp_{ this };

    ~AxPluginSite() { pthread_mutex_destroy(&mu_); }

public:
    AxPluginSite(IMshtmlDocumentHost *dh, std::weak_ptr<ActiveXHostImpl> owner, LONG w, LONG h)
        : doc_host_(dh), owner_(std::move(owner))
    {
        pos_rect_ = RECT{ 0, 0, w > 0 ? w : 300, h > 0 ? h : 200 };
    }

    void set_owner(std::weak_ptr<ActiveXHostImpl> owner)
    {
        tt::SysvScopedLock l(mu_);
        owner_ = std::move(owner);
    }

    void detach()
    {
        tt::SysvScopedLock l(mu_);
        doc_host_ = nullptr;
        owner_.reset();
    }

    bool is_ui_active()
    {
        tt::SysvScopedLock l(mu_);
        return ui_active_;
    }

    void set_pos_size(LONG w, LONG h)
    {
        tt::SysvScopedLock l(mu_);
        if (w > 0) pos_rect_.right = pos_rect_.left + w;
        if (h > 0) pos_rect_.bottom = pos_rect_.top + h;
    }

    RECT get_pos_rect()
    {
        tt::SysvScopedLock l(mu_);
        return pos_rect_;
    }

    void set_ready_state(LONG rs)
    {
        tt::SysvScopedLock l(mu_);
        ready_state_ = rs;
    }

    LONG get_ready_state()
    {
        tt::SysvScopedLock l(mu_);
        return ready_state_;
    }

    void refresh_readystate_from_owner();
    void query_owner_inplace_window();

    IAdviseSinkEx_ax *advise_iface() { return &advise_; }
    IPropertyNotifySink_ax *prop_notif_iface() { return &prop_notif_; }

    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        HRESULT err = E_NOINTERFACE;
        GUID giid{};
        if (!mshtml_probe_qi(tt_refiid_ptr(riid), ppv, &giid, &err)) return err;
        if (giid == IID_IUnknown || giid == IID_IOleClientSite_ax)
            return tt::com_publish(ppv, static_cast<IOleClientSite_ax *>(this), this);
        if (giid == IID_IAdviseSink_ax || giid == IID_IAdviseSinkEx_ax)
            return tt::com_publish(ppv, static_cast<IAdviseSinkEx_ax *>(&advise_), this);
        if (giid == IID_IPropertyNotifySink_ax)
            return tt::com_publish(ppv, static_cast<IPropertyNotifySink_ax *>(&prop_notif_), this);
        if (giid == IID_IDispatch_ax)
            return tt::com_publish(ppv, static_cast<IDispatch *>(&ambient_), this);
        if (giid == IID_IOleWindow_ax || giid == IID_IOleInPlaceSite_ax || giid == IID_IOleInPlaceSiteEx_ax)
            return tt::com_publish(ppv, static_cast<IOleInPlaceSiteEx_ax *>(&inplace_), this);
        if (giid == IID_IOleControlSite_ax)
            return tt::com_publish(ppv, static_cast<IOleControlSite_ax *>(&ctrl_site_), this);
        if (giid == IID_IBindHost_ax)
            return tt::com_publish(ppv, static_cast<IBindHost_ax *>(&bind_host_), this);
        if (giid == IID_IServiceProvider_ax)
            return tt::com_publish(ppv, static_cast<IServiceProvider_ax *>(&sp_), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL); if (r == 0) TT_COM_DELETE_THIS(); return (ULONG)r; }

    /* IOleClientSite */
    HRESULT WINAPI SaveObject() override { return S_OK; }
    HRESULT WINAPI GetMoniker(DWORD, DWORD dwWhichMoniker, void **ppmk) override
    {
        if (!tt::com_clear(ppmk)) return E_POINTER;
        if (dwWhichMoniker != 1 /* OLEWHICHMK_CONTAINER */) return E_NOTIMPL;
        auto *h = lock_doc();
        if (!h) return E_FAIL;
        tt::UnwindUndo h_u(h, [](void *p) { if (p && !tt_unwind_ending) static_cast<IMshtmlDocumentHost *>(p)->host_release_inner(); });
        HRESULT hr = h->host_get_cur_moniker(ppmk);
        h_u.end();
        h->host_release_inner();
        return hr;
    }
    HRESULT WINAPI GetContainer(void **ppContainer) override
    {
        if (!tt::com_clear(ppContainer)) return E_POINTER;
        auto *h = lock_doc();
        if (!h) return E_FAIL;
        HRESULT hr = h->host_get_ole_container(ppContainer);
        h->host_release_inner();
        return hr;
    }
    HRESULT WINAPI ShowObject() override { return S_OK; }
    HRESULT WINAPI OnShowWindow(BOOL) override { return S_OK; }
    HRESULT WINAPI RequestNewObjectLayout() override { return S_OK; }
};

/* ================================================================== ActiveXHostImpl */

template <typename T>
static void ax_drop_sp_box(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *sp = static_cast<std::shared_ptr<T> *>(p);
    std::shared_ptr<T> local(std::move(*sp));
    delete sp;
}

class ActiveXHostImpl final : public IActiveXObjectHost, public std::enable_shared_from_this<ActiveXHostImpl> {
    /* Refcounted bundle of control COM interfaces so active callers holding a shared_ptr
     * never race with close() releasing COM pointers off-lock. */
    struct AxComState {
        AxPluginSite *site = nullptr;
        tt::IUnknown *unk = nullptr;
        IOleObject_ax *ole_obj = nullptr;
        IOleControl_ax *ole_ctrl = nullptr;
        IOleInPlaceObject_ax *ip_obj = nullptr;
        IDispatch *disp = nullptr;
        IDispatchEx_ax *dispex = nullptr;

        /* Chained-SEH-safe drainer: pops & nulls each guest COM pointer before Release() so an
         * SEH unwind resumes on remaining interfaces and deletes st without leaking; skips all
         * guest Release()/delete during tt_unwind_ending. */
        static void drain_and_delete(void *p)
        {
            auto *st = static_cast<AxComState *>(p);
            if (!st || tt_unwind_ending) return;
            if (st->site) st->site->detach();
            auto take_next = [&]() -> tt::IUnknown * {
                if (auto *r = st->ip_obj)   { st->ip_obj = nullptr;   return r; }
                if (auto *r = st->ole_ctrl) { st->ole_ctrl = nullptr; return r; }
                if (auto *r = st->ole_obj)  { st->ole_obj = nullptr;  return r; }
                if (auto *r = st->dispex)   { st->dispex = nullptr;   return r; }
                if (auto *r = st->disp)     { st->disp = nullptr;     return r; }
                if (auto *r = st->unk)      { st->unk = nullptr;      return r; }
                return nullptr;
            };
            while (tt::IUnknown *u = take_next()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::UnwindUndo retry(st, drain_and_delete, false, true);
                ax_safe_release(u);
                retry.end();
            }
            if (AxPluginSite *s = st->site) {
                st->site = nullptr;
                s->Release();
            }
            delete st;
        }
    };

    struct AxComDeleter {
        void operator()(AxComState *st) const noexcept { AxComState::drain_and_delete(st); }
    };

    static std::shared_ptr<AxComState> make_com_state()
    {
        void *cb = malloc(64);
        if (!cb) return {};
        AxComState *raw = new (std::nothrow) AxComState();
        if (!raw) { free(cb); return {}; }
        return std::shared_ptr<AxComState>(raw, AxComDeleter(), AxPreallocAlloc<char>(cb));
    }

    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    IMshtmlDocumentHost *doc_host_ = nullptr;
    LONG init_w_ = 300;
    LONG init_h_ = 200;
    std::shared_ptr<AxComState> com_;
    bool inplace_active_ = false;
    bool closed_ = false;

    /* Disjoint ActiveX DISPID remapping (kAxDispidBase .. kAxDispidMax), guarded by mu_ */
    std::vector<DISPID> disp_map_;

    /* Event connection point state (guarded by mu_) */
    bool has_ev_sink_ = false;
    GUID ev_source_iid_{};
    DWORD ev_cookie_ = 0;
    std::shared_ptr<AxEventSink> ev_sink_;
    std::unordered_map<std::u16string, DISPID> ev_name_to_dispid_;

    std::shared_ptr<AxComState> snap_com()
    {
        tt::SysvScopedLock l(mu_);
        if (closed_) return nullptr;
        return com_;
    }

    std::shared_ptr<AxComState> *box_com()
    {
        return new (std::nothrow) std::shared_ptr<AxComState>(snap_com());
    }

    static void free_com_box(void *p) { ax_drop_sp_box<AxComState>(p); }

    static void probe_disp_prop_on(IDispatch *d, DISPID id, LONG *out_i4 = nullptr)
    {
        if (!d || !tt_probe_com_iface(d, 7, true)) return;
        DISPPARAMS dp{};
        VARIANT res{};
        tt_VariantInit(&res);
        UINT arg_err = 0;
        GUID iid_null{};
        HRESULT hr = E_FAIL;
        {
            tt::AppCall app;
            hr = d->Invoke(id, iid_null, 0, 2 /* DISPATCH_PROPERTYGET */, &dp, &res, nullptr, &arg_err);
        }
        if (hr >= 0 && out_i4 && res.vt == VT_I4) *out_i4 = res.lVal;
        tt_VariantClear(&res);
    }

    void activate_in_place(bool send_extent = true)
    {
        auto *ch = new (std::nothrow) std::shared_ptr<AxComState>();
        if (!ch) return;
        tt::UnwindUndo ch_u(ch, free_com_box);
        IOleObject_ax *ole = nullptr;
        AxPluginSite *site = nullptr;
        tt::IUnknown *unk = nullptr;
        IOleInPlaceObject_ax *ip = nullptr;
        IMshtmlDocumentHost *dh = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_ || inplace_active_ || !com_) { ch_u.end(); delete ch; return; }
            *ch = com_;
            ole = (*ch)->ole_obj;
            site = (*ch)->site;
            unk = (*ch)->unk;
            ip = (*ch)->ip_obj;
            dh = doc_host_;
            if (!ole || !site) { ch_u.end(); delete ch; return; }
            inplace_active_ = true;
        }
        HWND hwnd = dh ? dh->host_get_doc_hwnd() : nullptr;
        RECT pos = site->get_pos_rect();

        if (tt_probe_com_iface(ole, 19, true)) {
            if (send_extent) {
                /* HIMETRIC extent (96 DPI: 1 px = 2540/96 himetric) */
                SIZE sz{};
                sz.cx = ((pos.right - pos.left) * 2540 + 48) / 96;
                sz.cy = ((pos.bottom - pos.top) * 2540 + 48) / 96;
                { tt::AppCall app; ole->SetExtent(1 /* DVASPECT_CONTENT */, &sz); }
                SIZE got{};
                { tt::AppCall app; ole->GetExtent(1 /* DVASPECT_CONTENT */, &got); }
            }
            {
                tt::AppCall app;
                ole->DoVerb(-5 /* OLEIVERB_INPLACEACTIVATE */, nullptr, site, 0, hwnd, &pos);
            }
        }

        /* Re-read ip after DoVerb (OnInPlaceActivate -> query_inplace_window may have populated it). */
        {
            tt::SysvScopedLock l(mu_);
            if (!closed_) ip = (*ch)->ip_obj;
        }
        if (!ip && unk && tt_probe_com_iface(unk, 3, true)) {
            IOleInPlaceObject_ax *qi_ip = nullptr;
            if (ax_qi_safe(unk, IID_IOleInPlaceObject_ax, &qi_ip) < 0)
                qi_ip = nullptr;
            if (qi_ip) {
                IOleInPlaceObject_ax *discard = nullptr;
                {
                    tt::SysvScopedLock l(mu_);
                    if (!closed_ && !(*ch)->ip_obj) { (*ch)->ip_obj = qi_ip; ip = qi_ip; }
                    else { ip = (*ch)->ip_obj; discard = qi_ip; }
                }
                ax_safe_release(discard);
            }
        }
        if (ip && tt_probe_com_iface(ip, 8, true)) {
            HWND plug_hwnd = nullptr;
            { tt::AppCall app; ip->GetWindow(&plug_hwnd); }
            { tt::AppCall app; ip->SetObjectRects(&pos, &pos); }
        }
        ch_u.end();
        free_com_box(ch);
    }

    bool discover_event_interface()
    {
        auto *ch = new (std::nothrow) std::shared_ptr<AxComState>();
        if (!ch) return false;
        tt::CallRefs refs;
        refs.hold(ch, free_com_box);
        auto safe_rel = [](void *p) {
            tt::IUnknown *u = static_cast<tt::IUnknown *>(p);
            ax_safe_release(u);
        };
        struct TaGuard { ::ITypeInfo *ti; ::TYPEATTR *ta; };
        struct FdGuard { ::ITypeInfo *ti; ::FUNCDESC *fd; };
        auto rel_ta = [](void *p) {
            auto *g = static_cast<TaGuard *>(p);
            ::ITypeInfo *ti = g->ti;
            ::TYPEATTR *ta = g->ta;
            delete g;
            if (!tt_unwind_ending && ti && ta) { tt::AppCall app; ti->ReleaseTypeAttr(ta); }
        };
        auto rel_fd = [](void *p) {
            auto *g = static_cast<FdGuard *>(p);
            ::ITypeInfo *ti = g->ti;
            ::FUNCDESC *fd = g->fd;
            delete g;
            if (!tt_unwind_ending && ti && fd) { tt::AppCall app; ti->ReleaseFuncDesc(fd); }
        };

        tt::IUnknown *unk = nullptr;
        IOleControl_ax *ole_ctrl = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) return false;
            if (has_ev_sink_) return true;
            *ch = com_;
            if (*ch) { unk = (*ch)->unk; ole_ctrl = (*ch)->ole_ctrl; }
        }
        if (!*ch || !unk || !tt_probe_com_iface(unk, 3, true)) return false;

        IProvideClassInfo_ax *pci = nullptr;
        if (ax_qi_safe(unk, IID_IProvideClassInfo_ax, &pci) < 0)
            pci = nullptr;
        if (!pci) return false;
        refs.hold(pci, safe_rel);
        if (!tt_probe_com_iface(pci, 4, true)) return false;

        ::ITypeInfo *co_ti = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = pci->GetClassInfo(&co_ti); }
        if (co_ti) refs.hold(co_ti, safe_rel);
        refs.undo(pci);
        if (hr < 0 || !co_ti || !tt_probe_com_iface(co_ti, 21, true)) return false;

        /* Inspect coclass TYPEATTR to find IMPLTYPEFLAG_FDEFAULT | IMPLTYPEFLAG_FSOURCE */
        ::TYPEATTR *ta = nullptr;
        { tt::AppCall app; hr = co_ti->GetTypeAttr(&ta); }
        ::ITypeInfo *src_ti = nullptr;
        if (hr >= 0 && ta) {
            auto *tg = new (std::nothrow) TaGuard{ co_ti, ta };
            if (!tg) { { tt::AppCall app; co_ti->ReleaseTypeAttr(ta); } return false; }
            refs.hold(tg, rel_ta);
            if (tt_mem_readable(ta, sizeof(::TYPEATTR))) {
                WORD n = ta->cImplTypes;
                for (WORD i = 0; i < n; i++) {
                    INT flags = 0;
                    { tt::AppCall app; hr = co_ti->GetImplTypeFlags(i, &flags); }
                    if (hr >= 0 && (flags & 0x3) == 0x3 /* IMPLTYPEFLAG_FDEFAULT | IMPLTYPEFLAG_FSOURCE */) {
                        DWORD href = 0;
                        { tt::AppCall app; hr = co_ti->GetRefTypeOfImplType(i, &href); }
                        if (hr >= 0) {
                            HRESULT ghr;
                            { tt::AppCall app; ghr = co_ti->GetRefTypeInfo(href, &src_ti); }
                            if (src_ti) refs.hold(src_ti, safe_rel);
                            if (ghr < 0) src_ti = nullptr;
                        }
                        break;
                    }
                }
            }
            refs.undo(tg);
        }
        refs.undo(co_ti);
        if (!src_ti || !tt_probe_com_iface(src_ti, 21, true)) return false;

        GUID src_iid{};
        tt::Box<std::unordered_map<std::u16string, DISPID>> local_map_b;
        if (!local_map_b) return false;
        auto &local_map = *local_map_b;
        ::TYPEATTR *sta = nullptr;
        { tt::AppCall app; hr = src_ti->GetTypeAttr(&sta); }
        if (hr >= 0 && sta) {
            auto *stg = new (std::nothrow) TaGuard{ src_ti, sta };
            if (!stg) { { tt::AppCall app; src_ti->ReleaseTypeAttr(sta); } return false; }
            refs.hold(stg, rel_ta);
            if (tt_mem_readable(sta, sizeof(::TYPEATTR))) {
                src_iid = sta->guid;
                WORD nf = sta->cFuncs;
                for (WORD i = 0; i < nf; i++) {
                    ::FUNCDESC *fd = nullptr;
                    { tt::AppCall app; hr = src_ti->GetFuncDesc(i, &fd); }
                    if (hr >= 0 && fd) {
                        auto *fdg = new (std::nothrow) FdGuard{ src_ti, fd };
                        if (!fdg) { { tt::AppCall app; src_ti->ReleaseFuncDesc(fd); } return false; }
                        refs.hold(fdg, rel_fd);
                        if (tt_mem_readable(fd, sizeof(::FUNCDESC))) {
                            BSTR fnm = nullptr;
                            UINT got = 0;
                            { tt::AppCall app; src_ti->GetNames(fd->memid, &fnm, 1, &got); }
                            if (got >= 1 && fnm) {
                                std::u16string nm;
                                if (tt_peek_guest_wstr(fnm, nm, false)) {
                                    for (char16_t &c2 : nm) if (c2 >= u'A' && c2 <= u'Z') c2 = (char16_t)(c2 + 32);
                                    auto it = local_map.find(nm);
                                    if (it != local_map.end()) it->second = fd->memid;
                                    else if (tt::try_hash_insert_probe(local_map)) local_map.emplace(std::move(nm), fd->memid);
                                }
                                tt_SysFreeString(fnm);
                            }
                        }
                        refs.undo(fdg);
                    }
                }
            }
            refs.undo(stg);
        }
        refs.undo(src_ti);

        /* Advise our AxEventSink onto the control's IConnectionPointContainer */
        IConnectionPointContainer_ax *cpc = nullptr;
        if (ax_qi_safe(unk, IID_IConnectionPointCont_ax, &cpc) < 0)
            cpc = nullptr;
        if (!cpc) return false;
        refs.hold(cpc, safe_rel);
        if (!tt_probe_com_iface(cpc, 5, true)) return false;
        if (ole_ctrl && tt_probe_com_iface(ole_ctrl, 6, true)) {
            tt::AppCall app;
            ole_ctrl->OnAmbientPropertyChange(-1 /* DISPID_UNKNOWN */);
        }
        IConnectionPoint_ax *cp = nullptr;
        { tt::AppCall app; hr = cpc->FindConnectionPoint(src_iid, &cp); }
        if (cp) refs.hold(cp, safe_rel);
        refs.undo(cpc);
        if (hr < 0 || !cp || !tt_probe_com_iface(cp, 7, true)) return false;

        auto *raw_sink = new (std::nothrow) AxEventSink(src_iid);
        if (!raw_sink) return false;
        refs.hold(raw_sink, [](void *p) { static_cast<AxEventSink *>(p)->Release(); });
        DWORD cookie = 0;
        { tt::AppCall app; hr = cp->Advise(raw_sink, &cookie); }
        if (hr < 0) return false;
        auto sink = tt::try_wrap_shared<AxEventSink>(raw_sink, [](AxEventSink *p) { if (p) p->Release(); });
        refs.give(raw_sink);
        if (!sink) {
            { tt::AppCall app; cp->Unadvise(cookie); }
            refs.undo(cp);
            return false;
        }
        bool installed = false;
        {
            tt::SysvScopedLock l(mu_);
            if (!closed_ && !has_ev_sink_) {
                ev_source_iid_ = src_iid;
                ev_cookie_ = cookie;
                ev_sink_ = std::move(sink);
                ev_name_to_dispid_ = std::move(local_map);
                has_ev_sink_ = true;
                installed = true;
            }
        }
        sink.reset();
        if (!installed) {
            tt::AppCall app;
            cp->Unadvise(cookie);
        }
        refs.undo(cp);
        tt::SysvScopedLock l(mu_);
        return !closed_ && has_ev_sink_;
    }

public:
    ActiveXHostImpl(IMshtmlDocumentHost *dh, LONG w, LONG h)
        : doc_host_(dh), init_w_(w), init_h_(h) {}

    ~ActiveXHostImpl() override
    {
        close();
        pthread_mutex_destroy(&mu_);
    }

    void refresh_readystate()
    {
        auto *ch = new (std::nothrow) std::shared_ptr<AxComState>();
        if (!ch) return;
        tt::UnwindUndo ch_u(ch, free_com_box);
        IDispatch *d = nullptr;
        AxPluginSite *s = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            if (!closed_ && com_) {
                *ch = com_;
                d = (*ch)->disp;
                s = (*ch)->site;
            }
        }
        if (*ch) {
            LONG rs = 4;
            probe_disp_prop_on(d, kDispidReadyState, &rs);
            if (s) s->set_ready_state(rs);
        }
        ch_u.end();
        free_com_box(ch);
    }

    void query_inplace_window()
    {
        auto *ch = new (std::nothrow) std::shared_ptr<AxComState>();
        if (!ch) return;
        tt::UnwindUndo ch_u(ch, free_com_box);
        tt::IUnknown *u = nullptr;
        IOleInPlaceObject_ax *ip = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            if (!closed_ && com_) {
                *ch = com_;
                u = (*ch)->unk;
                ip = (*ch)->ip_obj;
            }
        }
        if (*ch) {
            if (!ip && u && tt_probe_com_iface(u, 3, true)) {
                IOleInPlaceObject_ax *qi_ip = nullptr;
                if (ax_qi_safe(u, IID_IOleInPlaceObject_ax, &qi_ip) < 0)
                    qi_ip = nullptr;
                if (qi_ip) {
                    IOleInPlaceObject_ax *discard = nullptr;
                    {
                        tt::SysvScopedLock l(mu_);
                        if (!closed_ && !(*ch)->ip_obj) { (*ch)->ip_obj = qi_ip; ip = qi_ip; }
                        else { ip = (*ch)->ip_obj; discard = qi_ip; }
                    }
                    ax_safe_release(discard);
                }
            }
            if (ip && tt_probe_com_iface(ip, 5, true)) {
                HWND plug_hwnd = nullptr;
                tt::AppCall app;
                ip->GetWindow(&plug_hwnd);
            }
        }
        ch_u.end();
        free_com_box(ch);
    }

    bool init(const GUID &clsid, const std::vector<ActiveXParam> &params, bool has_params, bool is_attached)
    {
        auto *ch = new (std::nothrow) std::shared_ptr<AxComState>(make_com_state());
        if (!ch || !*ch) { delete ch; return false; }
        tt::CallRefs refs;
        refs.hold(ch, free_com_box);
        tt::UnwindUndo init_u(this, [](void *p) { if (p && !tt_unwind_ending) static_cast<ActiveXHostImpl *>(p)->close(); });
        AxComState *cs = ch->get();
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) { init_u.end(); return false; }
            com_ = *ch;
        }
        auto safe_rel = [](void *p) {
            tt::IUnknown *u = static_cast<tt::IUnknown *>(p);
            ax_safe_release(u);
        };
        auto store_field = [&](auto &slot, auto *val) -> bool {
            tt::SysvScopedLock l(mu_);
            if (closed_) return false;
            slot = val;
            return true;
        };

        auto *site = new (std::nothrow) AxPluginSite(doc_host_, weak_from_this(), init_w_, init_h_);
        if (!site) { init_u.end(); return false; }
        if (!store_field(cs->site, site)) { site->Release(); init_u.end(); return false; }

        using cci_fn = HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
        static void *cci_slot_ = nullptr;
        auto cci = reinterpret_cast<cci_fn>(tt_cached_builtin(&cci_slot_, "ole32", "CoCreateInstance"));
        if (!cci) { init_u.end(); return false; }

        tt::IUnknown *unk = nullptr;
        HRESULT hr = E_FAIL;
        {
            GUID g_clsid = clsid;
            GUID g_unk = IID_IUnknown;
            tt::AppCall app;
            hr = cci(&g_clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */ | 2 /* CLSCTX_INPROC_HANDLER */,
                     &g_unk, reinterpret_cast<void **>(&unk));
        }
        if (hr < 0 || !unk || !tt_probe_com_iface(unk, 3, true)) {
            ax_safe_release(unk);
            init_u.end();
            return false;
        }
        if (!store_field(cs->unk, unk)) { ax_safe_release(unk); init_u.end(); return false; }

        /* Respect IObjectSafety if implemented */
        IObjectSafety_ax *safety = nullptr;
        if (ax_qi_safe(unk, IID_IObjectSafety_ax, &safety) < 0)
            safety = nullptr;
        if (safety) {
            refs.hold(safety, safe_rel);
            if (tt_probe_com_iface(safety, 5, true)) {
                GUID g_disp = IID_IDispatch_ax;
                DWORD sup = 0, ena = 0;
                { tt::AppCall app; safety->GetInterfaceSafetyOptions(g_disp, &sup, &ena); }
                DWORD want = sup & 0x3u;
                if (want) {
                    tt::AppCall app;
                    safety->SetInterfaceSafetyOptions(g_disp, want, want);
                }
            }
            refs.undo(safety);
        }

        /* Query IDispatch / IDispatchEx */
        IDispatch *disp = nullptr;
        if (ax_qi_safe(unk, IID_IDispatch_ax, &disp) < 0)
            disp = nullptr;
        if (disp && !tt_probe_com_iface(disp, 7, true)) ax_safe_release(disp);
        if (disp) {
            if (!store_field(cs->disp, disp)) { ax_safe_release(disp); init_u.end(); return false; }
            IDispatchEx_ax *dispex = nullptr;
            if (ax_qi_safe(disp, IID_IDispatchEx_ax, &dispex) < 0)
                dispex = nullptr;
            if (dispex && !tt_probe_com_iface(dispex, 15, true)) ax_safe_release(dispex);
            if (dispex && !store_field(cs->dispex, dispex)) { ax_safe_release(dispex); init_u.end(); return false; }
        }

        /* Query IOleObject & IOleControl */
        IOleObject_ax *ole_obj = nullptr;
        if (ax_qi_safe(unk, IID_IOleObject_ax, &ole_obj) < 0)
            ole_obj = nullptr;
        if (ole_obj && !tt_probe_com_iface(ole_obj, 24, true)) ax_safe_release(ole_obj);
        if (ole_obj && !store_field(cs->ole_obj, ole_obj)) { ax_safe_release(ole_obj); init_u.end(); return false; }

        IOleControl_ax *ole_ctrl = nullptr;
        if (ax_qi_safe(unk, IID_IOleControl_ax, &ole_ctrl) < 0)
            ole_ctrl = nullptr;
        if (ole_ctrl && !tt_probe_com_iface(ole_ctrl, 7, true)) ax_safe_release(ole_ctrl);
        if (ole_ctrl && !store_field(cs->ole_ctrl, ole_ctrl)) { ax_safe_release(ole_ctrl); init_u.end(); return false; }

        if (ole_obj) {
            if (ole_ctrl) {
                tt::AppCall app;
                ole_ctrl->FreezeEvents(TRUE);
            }

            /* Try IQuickActivate first; fall back to GetMiscStatus + SetClientSite + IViewObject */
            IQuickActivate_ax *qa = nullptr;
            if (ax_qi_safe(unk, IID_IQuickActivate_ax, &qa) < 0)
                qa = nullptr;
            bool did_qa = false;
            if (qa) {
                refs.hold(qa, safe_rel);
                if (tt_probe_com_iface(qa, 4, true)) {
                    QACONTAINER_ax qac{};
                    qac.cbSize = sizeof(qac);
                    qac.pClientSite = site;
                    qac.pAdviseSink = site->advise_iface();
                    qac.pPropertyNotifySink = site->prop_notif_iface();
                    qac.dwAmbientFlags = 0x80u /* SUPPORTSMNEMONICS */ | 0x40u /* MESSAGEREFLECT */ | 0x04u /* USERMODE */;
                    qac.colorBack = 0xFFFFFFu;
                    QACONTROL_ax qactrl{};
                    qactrl.cbSize = sizeof(qactrl);
                    { tt::AppCall app; hr = qa->QuickActivate(&qac, &qactrl); }
                    did_qa = (hr >= 0);
                }
                refs.undo(qa);
            }

            if (!did_qa) {
                DWORD misc = 0;
                { tt::AppCall app; ole_obj->GetMiscStatus(1 /* DVASPECT_CONTENT */, &misc); }
                { tt::AppCall app; ole_obj->SetClientSite(site); }
                IViewObjectEx_ax *voe = nullptr;
                if (ax_qi_safe(unk, IID_IViewObjectEx_ax, &voe) < 0)
                    voe = nullptr;
                if (voe) refs.hold(voe, safe_rel);
                if (voe && tt_probe_com_iface(voe, 12, true)) {
                    { tt::AppCall app; voe->SetAdvise(1 /* DVASPECT_CONTENT */, 0, site->advise_iface()); }
                    DWORD vs = 0;
                    { tt::AppCall app; voe->GetViewStatus(&vs); }
                } else {
                    IViewObject_ax *vo = nullptr;
                    if (ax_qi_safe(unk, IID_IViewObject_ax, &vo) < 0)
                        vo = nullptr;
                    if (vo) {
                        refs.hold(vo, safe_rel);
                        if (tt_probe_com_iface(vo, 8, true)) {
                            tt::AppCall app;
                            vo->SetAdvise(1, 0, site->advise_iface());
                        }
                        refs.undo(vo);
                    }
                }
                if (voe) refs.undo(voe);
            }
        }

        /* Load <param> properties via IPersistPropertyBag (or InitNew) */
        IPersistPropertyBag_ax *ppb = nullptr;
        if (ax_qi_safe(unk, IID_IPersistPropertyBag_ax, &ppb) < 0)
            ppb = nullptr;
        if (ppb) refs.hold(ppb, safe_rel);
        if (ppb && tt_probe_com_iface(ppb, 6, true)) {
            if (has_params || !params.empty()) {
                auto *bag = new (std::nothrow) AxPropertyBag(params);
                if (bag) {
                    refs.hold(bag, [](void *p) { static_cast<AxPropertyBag *>(p)->Release(); });
                    { tt::AppCall app; ppb->Load(bag, nullptr); }
                    refs.undo(bag);
                }
            } else {
                tt::AppCall app;
                ppb->InitNew();
            }
        } else {
            IPersistStreamInit_ax *psi = nullptr;
            if (ax_qi_safe(unk, IID_IPersistStreamInit_ax, &psi) < 0)
                psi = nullptr;
            if (psi) {
                refs.hold(psi, safe_rel);
                if (tt_probe_com_iface(psi, 9, true)) {
                    tt::AppCall app;
                    psi->InitNew();
                }
                refs.undo(psi);
            }
        }
        if (ppb) refs.undo(ppb);

        if (ole_ctrl) {
            tt::AppCall app;
            ole_ctrl->FreezeEvents(FALSE);
        }

        /* Probe initial READYSTATE */
        refresh_readystate();

        if (is_attached && ole_obj) activate_in_place();

        bool published = false;
        {
            tt::SysvScopedLock l(mu_);
            published = !closed_;
        }
        init_u.end();
        return published;
    }

    HRESULT get_object(IDispatch **p) override
    {
        if (!tt::com_clear(p)) return E_POINTER;
        auto *ch = box_com();
        if (!ch) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(ch, free_com_box);
        auto &c = *ch;
        if (!c || !c->disp || !tt_probe_com_iface(c->disp, 7, true)) return E_FAIL;
        IDispatch *disp = c->disp;
        probe_disp_prop_on(disp, kDispidSecurityCtx);
        { tt::AppCall app; disp->AddRef(); }
        refs.hold(disp, [](void *x) { IDispatch *d = static_cast<IDispatch *>(x); ax_safe_release(d); });
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), disp)) return E_POINTER;
        refs.give(disp);
        return S_OK;
    }

    HRESULT get_ready_state(LONG *p) override
    {
        if (!p) return E_POINTER;
        auto c = snap_com();
        LONG rs = (c && c->site) ? c->site->get_ready_state() : 4;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(p), (uint32_t)rs) ? S_OK : E_POINTER;
    }

    HRESULT query_wrapped_iface(const GUID &iid, void **ppv, tt::IUnknown *outer_elem) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        if (!outer_elem) return E_NOINTERFACE;
        auto *ch = box_com();
        if (!ch) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(ch, free_com_box);
        auto &c = *ch;
        if (!c || !c->unk || !tt_probe_com_iface(c->unk, 3, true)) return E_NOINTERFACE;

        tt::IUnknown *inner = nullptr;
        HRESULT hr = ax_qi_safe(c->unk, iid, &inner);
        if (hr < 0 || !inner || !tt_probe_com_iface(inner, 3, true)) {
            ax_safe_release(inner);
            return E_NOINTERFACE;
        }
        refs.hold(inner, [](void *p) { tt::IUnknown *u = static_cast<tt::IUnknown *>(p); ax_safe_release(u); });
        auto *wrap = new (std::nothrow) AxWrappedIface();
        if (!wrap) return E_OUTOFMEMORY;
        refs.hold(wrap, [](void *p) { delete static_cast<AxWrappedIface *>(p); });
        /* Match Trident wrapping refcount sequence (AddRef on wrap, Release original QI ref). */
        { tt::AppCall app; inner->AddRef(); }
        { tt::AppCall app; inner->Release(); }
        wrap->lpVtbl = g_ax_wrap_vtbl;
        wrap->inner = inner;
        wrap->outer = outer_elem;
        wrap->refs = 1;
        outer_elem->AddRef();
        if (!tt::com_poke_ptr_ms(ppv, wrap)) {
            outer_elem->Release();
            return E_POINTER;
        }
        refs.give(wrap);
        refs.give(inner);
        return S_OK;
    }

    HRESULT forward_get_dispid(const std::u16string &name, DWORD grfdex, DISPID *out_id) override
    {
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out_id), (uint32_t)-1)) return E_POINTER;
        if (name.empty()) return kDispEUnknown_ax;
        auto *ch = box_com();
        if (!ch) return E_OUTOFMEMORY;
        tt::CallRefs refs;
        refs.hold(ch, free_com_box);
        auto &c = *ch;
        if (!c || !c->disp) return kDispEUnknown_ax;

        BSTR bnm = tt_alloc_bstr(name);
        if (!bnm) return E_OUTOFMEMORY;
        refs.hold(bnm, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
        DISPID inner = -1;
        HRESULT hr = kDispEUnknown_ax;
        if (c->dispex && tt_probe_com_iface(c->dispex, 15, true)) {
            tt::AppCall app;
            hr = c->dispex->GetDispID(bnm, grfdex, &inner);
        } else if (tt_probe_com_iface(c->disp, 7, true)) {
            WCHAR *w = bnm;
            GUID iid_null{};
            tt::AppCall app;
            hr = c->disp->GetIDsOfNames(iid_null, &w, 1, 0, &inner);
        }
        refs.undo(bnm);
        if (hr < 0) return hr;

        /* Remap into disjoint kAxDispidBase..kAxDispidMax range so control DISPIDs (1..40, etc.) never collide with DOM built-ins */
        DISPID mapped = -1;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) return kDispEUnknown_ax;
            for (size_t i = 0; i < disp_map_.size(); i++) {
                if (disp_map_[i] == inner) {
                    mapped = kAxDispidBase + (DISPID)i;
                    break;
                }
            }
            if (mapped == -1) {
                mapped = kAxDispidBase + (DISPID)disp_map_.size();
                if (mapped > kAxDispidMax || !tt::try_vec_grow(disp_map_, disp_map_.size() + 1)) return E_OUTOFMEMORY;
                disp_map_.push_back(inner);
            }
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(out_id), (uint32_t)mapped)) return E_POINTER;
        return S_OK;
    }

    HRESULT forward_invoke(DISPID id, LCID lcid, WORD flags, DISPPARAMS *dp,
                           VARIANT *res, EXCEPINFO *ei, void *sp_caller) override
    {
        if (res && !tt_mem_writable(res, sizeof(VARIANT))) return E_POINTER;
        if (id < kAxDispidBase || id > kAxDispidMax) return kDispEMember_ax;
        size_t idx = (size_t)(id - kAxDispidBase);
        struct FwdHold {
            std::shared_ptr<AxComState> c;
            EXCEPINFO *local_ei = nullptr;
            ~FwdHold()
            {
                if (EXCEPINFO *e = local_ei) {
                    local_ei = nullptr;
                    BSTR s = e->bstrSource, d = e->bstrDescription, hf = e->bstrHelpFile;
                    tt_heap_free(e);
                    if (s) tt_SysFreeString(s);
                    if (d) tt_SysFreeString(d);
                    if (hf) tt_SysFreeString(hf);
                }
                c.reset();
            }
        };
        tt::Box<FwdHold> fh;
        if (!fh) return E_OUTOFMEMORY;
        DISPID inner = -1;
        IDispatch *disp = nullptr;
        IDispatchEx_ax *dispex = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_ || !com_ || idx >= disp_map_.size()) return kDispEMember_ax;
            fh->c = com_;
            disp = fh->c->disp;
            dispex = fh->c->dispex;
            inner = disp_map_[idx];
        }
        if (!disp || !tt_probe_com_iface(disp, 7, true)) return kDispEMember_ax;
        probe_disp_prop_on(disp, kDispidSecurityCtx);
        const bool caller_ei = (ei && tt_mem_writable(ei, sizeof(EXCEPINFO)));
        if (!caller_ei) {
            fh->local_ei = static_cast<EXCEPINFO *>(tt_heap_alloc(sizeof(EXCEPINFO), true));
            if (!fh->local_ei) return E_OUTOFMEMORY;
        }
        EXCEPINFO *use_ei = caller_ei ? ei : fh->local_ei;
        DISPPARAMS empty{};
        DISPPARAMS *use_dp = (dp && tt_mem_readable(dp, sizeof(DISPPARAMS))) ? dp : &empty;
        HRESULT hr;
        if (dispex && tt_probe_com_iface(dispex, 15, true)) {
            tt::AppCall app;
            hr = dispex->InvokeEx(inner, lcid, flags, use_dp, res, use_ei, sp_caller);
        } else {
            GUID iid_null{};
            tt::AppCall app;
            hr = disp->Invoke(inner, iid_null, lcid, flags, use_dp, res, use_ei, nullptr);
        }
        return hr;
    }

    void on_size_changed(LONG w_px, LONG h_px) override
    {
        auto *ch = box_com();
        if (!ch) return;
        tt::UnwindUndo ch_u(ch, free_com_box);
        auto &c = *ch;
        if (c) {
            if (c->site) c->site->set_pos_size(w_px, h_px);
            if (c->ole_ctrl && tt_probe_com_iface(c->ole_ctrl, 6, true)) {
                tt::AppCall app;
                c->ole_ctrl->OnAmbientPropertyChange(-1 /* DISPID_UNKNOWN */);
            }
        }
        ch_u.end();
        free_com_box(ch);
    }

    void on_attached_to_doc() override
    {
        auto *ch = box_com();
        if (!ch) return;
        tt::UnwindUndo ch_u(ch, free_com_box);
        if (*ch && (*ch)->ole_obj) activate_in_place(false);
        ch_u.end();
        free_com_box(ch);
    }

    HRESULT bind_event(const std::u16string &event_name, IDispatch *handler) override
    {
        if (!handler) return E_FAIL;
        if (!discover_event_interface()) return E_NOINTERFACE;
        auto *sh = new (std::nothrow) std::shared_ptr<AxEventSink>();
        if (!sh) return E_OUTOFMEMORY;
        DISPID ev_id = -1;
        {
            std::u16string key = event_name;
            for (char16_t &ch : key) if (ch >= u'A' && ch <= u'Z') ch = (char16_t)(ch + 32);
            tt::SysvScopedLock l(mu_);
            if (closed_ || !ev_sink_) { delete sh; return E_NOINTERFACE; }
            auto it = ev_name_to_dispid_.find(key);
            if (it == ev_name_to_dispid_.end()) { delete sh; return kDispEUnknown_ax; }
            ev_id = it->second;
            *sh = ev_sink_;
        }
        tt::UnwindUndo sh_u(sh, ax_drop_sp_box<AxEventSink>);
        (*sh)->set_handler(ev_id, handler);
        sh_u.end();
        ax_drop_sp_box<AxEventSink>(sh);
        return S_OK;
    }

    void close() override
    {
        struct CloseHold {
            std::shared_ptr<AxComState> c;
            std::shared_ptr<AxEventSink> ev_sink;
            static void drop(void *x)
            {
                auto *h = static_cast<CloseHold *>(x);
                if (!h || tt_unwind_ending) return;
                if (h->ev_sink || h->c) {
                    tt::UnwindUndo retry(h, drop, false, true);
                    if (h->ev_sink) {
                        h->ev_sink->clear_handlers();
                        auto es = std::move(h->ev_sink);
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        es.reset();
                    }
                    if (h->c) {
                        auto cs = std::move(h->c);
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        if (cs->site) cs->site->detach();
                        cs.reset();
                    }
                    retry.end();
                }
                delete h;
            }
            ~CloseHold()
            {
                if (ev_sink) ev_sink->clear_handlers();
                if (c && c->site) c->site->detach();
            }
        };
        auto *hold = new (std::nothrow) CloseHold();
        CloseHold fallback;
        CloseHold &h = hold ? *hold : fallback;
        tt::UnwindUndo hold_u(hold, CloseHold::drop);
        tt::IUnknown *u = nullptr;
        IOleInPlaceObject_ax *ip = nullptr;
        IOleObject_ax *ole = nullptr;
        IDispatch *d = nullptr;
        AxPluginSite *s = nullptr;
        bool had_ev = false;
        GUID ev_iid{};
        DWORD ev_cookie = 0;
        bool was_ip_active = false;
        {
            tt::SysvScopedLock l(mu_);
            if (closed_) {
                hold_u.end();
                delete hold;
                return;
            }
            closed_ = true;
            h.c = std::move(com_);
            if (h.c) {
                u = h.c->unk;
                ip = h.c->ip_obj;
                ole = h.c->ole_obj;
                d = h.c->disp;
                s = h.c->site;
            }
            had_ev = has_ev_sink_; has_ev_sink_ = false;
            ev_iid = ev_source_iid_;
            ev_cookie = ev_cookie_; ev_cookie_ = 0;
            h.ev_sink = std::move(ev_sink_);
            ev_name_to_dispid_.clear();
            disp_map_.clear();
            was_ip_active = inplace_active_; inplace_active_ = false;
            doc_host_ = nullptr;
        }

        if (had_ev && u && tt_probe_com_iface(u, 3, true)) {
            IConnectionPointContainer_ax *cpc = nullptr;
            if (ax_qi_safe(u, IID_IConnectionPointCont_ax, &cpc) < 0)
                cpc = nullptr;
            if (cpc) {
                tt::UnwindUndo cpc_u(cpc, [](void *x) { if (x && !tt_unwind_ending) { auto *q = static_cast<IConnectionPointContainer_ax *>(x); ax_safe_release(q); } });
                if (tt_probe_com_iface(cpc, 5, true)) {
                    IConnectionPoint_ax *cp = nullptr;
                    { tt::AppCall app; cpc->FindConnectionPoint(ev_iid, &cp); }
                    if (cp) {
                        tt::UnwindUndo cp_u(cp, [](void *x) { if (x && !tt_unwind_ending) { auto *q = static_cast<IConnectionPoint_ax *>(x); ax_safe_release(q); } });
                        if (tt_probe_com_iface(cp, 7, true)) {
                            tt::AppCall app;
                            cp->Unadvise(ev_cookie);
                        }
                        cp_u.end();
                        ax_safe_release(cp);
                    }
                }
                cpc_u.end();
                ax_safe_release(cpc);
            }
        }
        if (h.ev_sink) {
            h.ev_sink->clear_handlers();
            h.ev_sink.reset();
        }

        if (ip && tt_probe_com_iface(ip, 8, true)) {
            if (s && s->is_ui_active()) {
                { tt::AppCall app; ip->UIDeactivate(); }
                probe_disp_prop_on(d, kDispidValid);
            }
            if (was_ip_active) {
                tt::AppCall app;
                ip->InPlaceDeactivate();
            }
        }
        if (ole && tt_probe_com_iface(ole, 7, true)) {
            { tt::AppCall app; ole->Close(1 /* OLECLOSE_NOSAVE */); }
            { tt::AppCall app; ole->SetClientSite(nullptr); }
        }

        if (s) s->detach();
        hold_u.end();
        CloseHold::drop(hold);
    }
};

void AxPluginSite::refresh_readystate_from_owner()
{
    auto *ow = new (std::nothrow) std::shared_ptr<ActiveXHostImpl>();
    if (!ow) return;
    { tt::SysvScopedLock l(mu_); *ow = owner_.lock(); }
    tt::UnwindUndo ow_u(ow, ax_drop_sp_box<ActiveXHostImpl>);
    if (*ow) (*ow)->refresh_readystate();
    ow_u.end();
    ax_drop_sp_box<ActiveXHostImpl>(ow);
}

void AxPluginSite::query_owner_inplace_window()
{
    auto *ow = new (std::nothrow) std::shared_ptr<ActiveXHostImpl>();
    if (!ow) return;
    { tt::SysvScopedLock l(mu_); *ow = owner_.lock(); }
    tt::UnwindUndo ow_u(ow, ax_drop_sp_box<ActiveXHostImpl>);
    if (*ow) (*ow)->query_inplace_window();
    ow_u.end();
    ax_drop_sp_box<ActiveXHostImpl>(ow);
}

std::shared_ptr<IActiveXObjectHost> tt_mshtml_create_activex_host(
    IMshtmlDocumentHost *doc_host,
    const std::u16string &classid_str,
    const std::vector<ActiveXParam> &params,
    bool has_params_section,
    bool is_attached,
    LONG width_px,
    LONG height_px)
{
    GUID clsid{};
    if (!parse_clsid_attr(classid_str, &clsid)) return nullptr;
    auto *axh = new (std::nothrow) std::shared_ptr<ActiveXHostImpl>(ax_make_shared_nothrow<ActiveXHostImpl>(doc_host, width_px, height_px));
    if (!axh || !*axh) { delete axh; return nullptr; }
    tt::UnwindUndo axh_u(axh, ax_drop_sp_box<ActiveXHostImpl>);
    if (!(*axh)->init(clsid, params, has_params_section, is_attached)) {
        (*axh)->close();
        axh_u.end();
        ax_drop_sp_box<ActiveXHostImpl>(axh);
        return nullptr;
    }
    axh_u.end();
    auto ax = std::move(*axh);
    delete axh;
    return ax;
}

} // namespace tt_mshtml
