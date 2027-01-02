/*
 * atl.dll: Active Template Library (ATL 3.0) runtime.
 *
 * Implements:
 *  - ATL Registrar COM class (CLSID {44EC053A-400F-11D0-9DCD-00A0C90391D3}, IRegistrar)
 *    with a real RGS registry script parser (HKCR/HKLM/HKCU/HKU, ForceRemove, NoRemove,
 *    val s/d/b, %TOKEN% replacement expansion, String/File/Resource Register & Unregister).
 *  - COM helpers: AtlAdvise, AtlUnadvise, AtlComPtrAssign, AtlComQIPtrAssign,
 *    AtlInternalQueryInterface, AtlMarshalPtrInProc, AtlUnmarshalPtr, AtlFreeMarshalStream,
 *    AtlGetObjectSourceInterface, AtlRegisterClassCategoriesHelper, AtlWaitWithMessageLoop,
 *    AtlGetVersion, AtlHiMetricToPixel, AtlPixelToHiMetric, AtlCreateTargetDC.
 *  - Persistence helpers: AtlIPersistStreamInit_Load/Save, AtlIPersistPropertyBag_Load/Save.
 *  - Module helpers: AtlModuleInit, AtlModuleTerm, AtlModuleAddTermFunc,
 *    AtlModuleAddCreateWndData, AtlModuleExtractCreateWndData, AtlModuleGetClassObject,
 *    AtlModuleRegisterClassObjects, AtlModuleRevokeClassObjects, AtlModuleRegisterServer,
 *    AtlModuleUnregisterServer, AtlModuleUnregisterServerEx, AtlModuleRegisterTypeLib,
 *    AtlModuleLoadTypeLib, AtlModuleRegisterWndClassInfoA/W,
 *    AtlModuleUpdateRegistryFromResourceD.
 *  - ActiveX control hosting: AtlAxWinInit, AtlAxAttachControl, AtlAxCreateControl,
 *    AtlAxCreateControlEx, AtlAxGetControl, AtlAxGetHost, AtlAxCreateDialogA/W,
 *    AtlAxDialogBoxA/W.
 */
#include "titania.h"
#include "util/open_eintr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/stack_room.h"
#include "util/guid.h"
#include "util/com_alloc.h"
#include "util/fd_io.h"
#include "util/oleaut_decl.h"
#include "util/reg_list.h"
#include "util/unwind_undo.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_cold.h"
#include "util/com_slots.h"
#include "util/istream_read.h"
#include "util/try_alloc.h"
#include "com.h"
#include "util/com_publish.h"
#include "com_server.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <ctype.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>
#include <new>

/* COM interfaces MUST have external linkage (named namespace, never anonymous) so GCC's
 * IPA devirtualizer cannot assume guest-implemented interfaces have no subclasses and
 * devirtualize calls to __cxa_pure_virtual. */
namespace tt_atl_com {

static inline HRESULT atl_qi(tt::IUnknown *u, const GUID &iid, void **out)
{
    return tt::com_qi_guest(u, iid, out);
}

struct IConnectionPoint_ : tt::IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *pIID) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(void **ppCPC) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pUnkSink, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI EnumConnections(void **ppEnum) = 0;
};

struct IConnectionPointContainer_ : tt::IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(void **ppEnum) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &riid, IConnectionPoint_ **ppCP) = 0;
};

struct IStream_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
    virtual HRESULT WINAPI Seek(LONGLONG dlibMove, DWORD dwOrigin, ULONGLONG *plibNewPosition) = 0;
};

struct IPropertyBag_ : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *pszPropName, void *pVar, void *pErrorLog) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *pszPropName, void *pVar) = 0;
};

struct IProvideClassInfo2_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassInfo(void **ppTI) = 0;
    virtual HRESULT WINAPI GetGUID(DWORD dwGuidKind, GUID *pGUID) = 0;
};

struct ITypeInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeAttr(void **ppTypeAttr) = 0;
    virtual HRESULT WINAPI GetTypeComp(void **ppTComp) = 0;
    virtual HRESULT WINAPI GetFuncDesc(UINT index, void **ppFuncDesc) = 0;
    virtual HRESULT WINAPI GetVarDesc(UINT index, void **ppVarDesc) = 0;
    virtual HRESULT WINAPI GetNames(LONG memid, WCHAR **rgBstrNames, UINT cMaxNames, UINT *pcNames) = 0;
    virtual HRESULT WINAPI GetRefTypeOfImplType(UINT index, DWORD *pRefType) = 0;
    virtual HRESULT WINAPI GetImplTypeFlags(UINT index, INT *pImplTypeFlags) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(WCHAR **rgszNames, UINT cNames, LONG *pMemId) = 0;
    virtual HRESULT WINAPI Invoke(void *pvInstance, LONG memid, WORD wFlags, void *pDispParams, void *pVarResult, void *pExcepInfo, UINT *puArgErr) = 0;
    virtual HRESULT WINAPI GetDocumentation(LONG memid, WCHAR **pBstrName, WCHAR **pBstrDocString, DWORD *pdwHelpContext, WCHAR **pBstrHelpFile) = 0;
    virtual HRESULT WINAPI GetDllEntry(LONG memid, int invKind, WCHAR **pBstrDllName, WCHAR **pBstrName, WORD *pwOrdinal) = 0;
    virtual HRESULT WINAPI GetRefTypeInfo(DWORD hRefType, ITypeInfo_ **ppTInfo) = 0;
    virtual HRESULT WINAPI AddressOfMember(LONG memid, int invKind, void **ppv) = 0;
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObj) = 0;
    virtual HRESULT WINAPI GetMops(LONG memid, WCHAR **pBstrMops) = 0;
    virtual HRESULT WINAPI GetContainingTypeLib(void **ppTLib, UINT *pIndex) = 0;
    virtual void WINAPI ReleaseTypeAttr(void *pTypeAttr) = 0;
};

struct ITypeLib_ : tt::IUnknown {
    virtual UINT WINAPI GetTypeInfoCount() = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT index, ITypeInfo_ **ppTInfo) = 0;
    virtual HRESULT WINAPI GetTypeInfoType(UINT index, int *pTKind) = 0;
    virtual HRESULT WINAPI GetTypeInfoOfGuid(const GUID &guid, ITypeInfo_ **ppTinfo) = 0;
    virtual HRESULT WINAPI GetLibAttr(void **ppTLibAttr) = 0;
    virtual HRESULT WINAPI GetTypeComp(void **ppTComp) = 0;
    virtual HRESULT WINAPI GetDocumentation(INT index, WCHAR **pBstrName, WCHAR **pBstrDocString, DWORD *pdwHelpContext, WCHAR **pBstrHelpFile) = 0;
    virtual HRESULT WINAPI IsName(WCHAR *szNameBuf, ULONG lHashVal, BOOL *pfName) = 0;
    virtual HRESULT WINAPI FindName(WCHAR *szNameBuf, ULONG lHashVal, ITypeInfo_ **ppTInfo, LONG *rgMemId, USHORT *pcFound) = 0;
    virtual void WINAPI ReleaseTLibAttr(void *pTLibAttr) = 0;
};

struct ICatRegister_ : tt::IUnknown {
    virtual HRESULT WINAPI RegisterCategories(ULONG cCategories, void *rgCategoryInfo) = 0;
    virtual HRESULT WINAPI UnRegisterCategories(ULONG cCategories, const GUID *rgcatid) = 0;
    virtual HRESULT WINAPI RegisterClassImplCategories(const GUID &rclsid, ULONG cCategories, const GUID *rgcatid) = 0;
    virtual HRESULT WINAPI UnRegisterClassImplCategories(const GUID &rclsid, ULONG cCategories, const GUID *rgcatid) = 0;
    virtual HRESULT WINAPI RegisterClassReqCategories(const GUID &rclsid, ULONG cCategories, const GUID *rgcatid) = 0;
    virtual HRESULT WINAPI UnRegisterClassReqCategories(const GUID &rclsid, ULONG cCategories, const GUID *rgcatid) = 0;
};

struct IRegistrar_ : tt::IUnknown {
    virtual HRESULT WINAPI AddReplacement(const WCHAR *key, const WCHAR *item) = 0;
    virtual HRESULT WINAPI ClearReplacements() = 0;
    virtual HRESULT WINAPI ResourceRegisterSz(const WCHAR *resFileName, const WCHAR *szID, const WCHAR *szType) = 0;
    virtual HRESULT WINAPI ResourceUnregisterSz(const WCHAR *resFileName, const WCHAR *szID, const WCHAR *szType) = 0;
    virtual HRESULT WINAPI FileRegister(const WCHAR *fileName) = 0;
    virtual HRESULT WINAPI FileUnregister(const WCHAR *fileName) = 0;
    virtual HRESULT WINAPI StringRegister(const WCHAR *data) = 0;
    virtual HRESULT WINAPI StringUnregister(const WCHAR *data) = 0;
    virtual HRESULT WINAPI ResourceRegister(const WCHAR *resFileName, UINT nID, const WCHAR *szType) = 0;
    virtual HRESULT WINAPI ResourceUnregister(const WCHAR *resFileName, UINT nID, const WCHAR *szType) = 0;
};

struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

struct IAxWinHostWindow_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateControl(const WCHAR *lpTricsData, HWND hWnd, IStream_ *pStream) = 0;
    virtual HRESULT WINAPI CreateControlEx(const WCHAR *lpTricsData, HWND hWnd, IStream_ *pStream, tt::IUnknown **ppUnk, const GUID &iidAdvise, tt::IUnknown *punkSink) = 0;
    virtual HRESULT WINAPI AttachControl(tt::IUnknown *pUnkControl, HWND hWnd) = 0;
    virtual HRESULT WINAPI QueryControl(const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI SetExternalDispatch(void *pDisp) = 0;
    virtual HRESULT WINAPI SetExternalUIHandler(void *pDisp) = 0;
};

struct IOleClientSite_ : tt::IUnknown {
    virtual HRESULT WINAPI SaveObject() = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI GetContainer(void **ppContainer) = 0;
    virtual HRESULT WINAPI ShowObject() = 0;
    virtual HRESULT WINAPI OnShowWindow(BOOL fShow) = 0;
    virtual HRESULT WINAPI RequestNewObjectLayout() = 0;
};

struct IOleObject_ : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(IOleClientSite_ *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(IOleClientSite_ **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *szContainerApp, const WCHAR *szContainerObj) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, void *pmk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI InitFromData(void *pDataObject, BOOL fCreation, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD dwReserved, void **ppDataObject) = 0;
    virtual HRESULT WINAPI DoVerb(LONG iVerb, void *lpmsg, IOleClientSite_ *pActiveSite, LONG lindex, HWND hwndParent, const void *lprcPosRect) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **ppEnumOleVerb) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD dwFormOfType, WCHAR **pszUserType) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD dwDrawAspect, void *psizel) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, void *psizel) = 0;
};

struct IOleInPlaceObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
    virtual HRESULT WINAPI InPlaceDeactivate() = 0;
    virtual HRESULT WINAPI UIDeactivate() = 0;
    virtual HRESULT WINAPI SetObjectRects(const void *lprcPosRect, const void *lprcClipRect) = 0;
    virtual HRESULT WINAPI ReactivateAndUndo() = 0;
};

struct ICreateErrorInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI SetGUID(const GUID *rguid) = 0;
    virtual HRESULT WINAPI SetSource(const WCHAR *szSource) = 0;
    virtual HRESULT WINAPI SetDescription(const WCHAR *szDescription) = 0;
    virtual HRESULT WINAPI SetHelpFile(const WCHAR *szHelpFile) = 0;
    virtual HRESULT WINAPI SetHelpContext(DWORD dwHelpContext) = 0;
};

} /* namespace tt_atl_com */

namespace {
using namespace tt_atl_com;

constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111u;
constexpr HRESULT CONNECT_E_NOCONNECTION_    = (HRESULT)0x80040200u;
constexpr HRESULT DISP_E_EXCEPTION_          = (HRESULT)0x80020009u;
constexpr HRESULT TYPE_E_CANTLOADLIBRARY_    = (HRESULT)0x80029C4Au;

TT_GUID(CLSID_Registrar_,             0x44EC053A, 0x400F, 0x11D0, 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3);
TT_GUID(IID_IRegistrarBase_,          0xE21F8A85, 0xB05D, 0x4243, 0x81, 0x83, 0xC7, 0xCB, 0x40, 0x55, 0x88, 0xF7);
TT_GUID(IID_IRegistrar_,              0x44EC053B, 0x400F, 0x11D0, 0x9D, 0xCD, 0x00, 0xA0, 0xC9, 0x03, 0x91, 0xD3);
TT_GUID(IID_IConnectionPointContainer_, 0xB196B284, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IProvideClassInfo2_,      0xA6BC3AC0, 0xDBAA, 0x11CE, 0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51);
TT_GUID(IID_IProvideClassInfo_,       0xB196B283, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IDispatch_,               0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStreamInit_,      0x7FD52380, 0x4E07, 0x101B, 0xAE, 0x2D, 0x08, 0x00, 0x2B, 0x2E, 0xC7, 0x13);
TT_GUID(IID_IOleObject_,              0x00000112, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleInPlaceObject_,       0x00000113, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleClientSite_,          0x00000118, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAxWinHostWindow_,        0xB6EA2050, 0x048A, 0x11D1, 0x82, 0xB9, 0x00, 0xC0, 0x4F, 0xB9, 0x94, 0x2E);
TT_GUID(CLSID_StdComponentCategoriesMgr_, 0x0002E005, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICatRegister_,            0x0002E012, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IErrorInfo_,              0x1CF2B120, 0x547D, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);

struct TLIBATTR_ {
    GUID  guid;
    DWORD lcid;
    int   syskind;
    WORD  wMajorVerNum;
    WORD  wMinorVerNum;
    WORD  wLibFlags;
};

struct DEVMODEA_ {
    char    dmDeviceName[32];
    WORD    dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
    DWORD   dmFields;
    int16_t dmOrientation, dmPaperSize, dmPaperLength, dmPaperWidth, dmScale, dmCopies, dmDefaultSource, dmPrintQuality;
    int16_t dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    char    dmFormName[32];
    WORD    dmLogPixels;
    DWORD   dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    DWORD   dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
};
struct DEVMODEW_ {
    WCHAR   dmDeviceName[32];
    WORD    dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
    DWORD   dmFields;
    int16_t dmOrientation, dmPaperSize, dmPaperLength, dmPaperWidth, dmScale, dmCopies, dmDefaultSource, dmPrintQuality;
    int16_t dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
    WCHAR   dmFormName[32];
    WORD    dmLogPixels;
    DWORD   dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
    DWORD   dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
};
static_assert(sizeof(DEVMODEA_) == 156 && sizeof(DEVMODEW_) == 220, "DEVMODE layout");

struct ATL_CS {
    void *DebugInfo;
    LONG LockCount;
    LONG RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
};
static_assert(sizeof(ATL_CS) == (TT_64 ? 40 : 24));

struct SIZEL_ { LONG cx, cy; };
struct RECT_  { LONG left, top, right, bottom; };

void atl_get_screen_dpi(int *dpi_x, int *dpi_y)
{
    typedef HDC (WINAPI *gdc_t)(HWND);
    typedef int (WINAPI *rdc_t)(HWND, HDC);
    typedef int (WINAPI *gdcaps_t)(HDC, int);
    static void *gdc_s, *rdc_s, *caps_s;
    auto gdc  = (gdc_t)tt_cached_builtin(&gdc_s, "user32", "GetDC");
    auto rdc  = (rdc_t)tt_cached_builtin(&rdc_s, "user32", "ReleaseDC");
    auto caps = (gdcaps_t)tt_cached_builtin(&caps_s, "gdi32", "GetDeviceCaps");
    int dx = 96, dy = 96;
    if (gdc && caps) {
        HDC hdc = gdc(nullptr);
        if (hdc) {
            int x = caps(hdc, 88 /* LOGPIXELSX */), y = caps(hdc, 90 /* LOGPIXELSY */);
            if (x > 0) dx = x;
            if (y > 0) dy = y;
            if (rdc) rdc(nullptr, hdc);
        }
    }
    *dpi_x = dx;
    *dpi_y = dy;
}
struct POINT_ { LONG x, y; };
struct MSG_   { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; POINT_ pt; };

struct DVTARGETDEVICE_ {
    DWORD tdSize;
    WORD  tdDriverNameOffset;
    WORD  tdDeviceNameOffset;
    WORD  tdPortNameOffset;
    WORD  tdExtDevmodeOffset;
    BYTE  tdData[1];
};

typedef LRESULT (WINAPI *WNDPROC_)(HWND, UINT, WPARAM, LPARAM);
typedef INT_PTR (WINAPI *DLGPROC_)(HWND, UINT, WPARAM, LPARAM);
typedef HRESULT (WINAPI *ATL_CREATORFUNC_)(void *pv, const GUID *riid, void **ppv);
typedef HRESULT (WINAPI *ATL_CREATORARGFUNC_)(void *pv, const GUID *riid, void **ppv, DWORD_PTR dw);
typedef const WCHAR *(WINAPI *ATL_DESCFUNCW_)(void);
typedef const struct ATL_CATMAP_ENTRY_ *(WINAPI *ATL_CATMAPFUNC_)(void);
typedef void (WINAPI *ATL_TERMFUNC_)(DWORD_PTR dw);

struct ATL_OBJMAP_ENTRYW_ {
    const GUID *pclsid;
    HRESULT (WINAPI *pfnUpdateRegistry)(BOOL bRegister);
    ATL_CREATORFUNC_ pfnGetClassObject;
    ATL_CREATORFUNC_ pfnCreateInstance;
    tt::IUnknown *pCF;
    DWORD dwRegister;
    ATL_DESCFUNCW_ pfnGetObjectDescription;
    ATL_CATMAPFUNC_ pfnGetCategoryMap;
    void (WINAPI *pfnObjectMain)(BOOL bStarting);
};

struct ATL_TERMFUNC_ELEM_ {
    ATL_TERMFUNC_ pFunc;
    DWORD_PTR dw;
    ATL_TERMFUNC_ELEM_ *pNext;
};

struct ATL_CREATE_WND_DATA_ {
    void *m_pThis;
    DWORD m_dwThreadID;
    ATL_CREATE_WND_DATA_ *m_pNext;
};

struct ATL_MODULEW_ {
    UINT cbSize;
    HINSTANCE m_hInst;
    HINSTANCE m_hInstResource;
    HINSTANCE m_hInstTypeLib;
    ATL_OBJMAP_ENTRYW_ *m_pObjMap;
    LONG m_nLockCnt;
    HANDLE m_hHeap;
    ATL_CS m_csStaticDataInit;
    ATL_CS m_csWindowCreate;
    ATL_CS m_csObjMap;
    DWORD dwAtlBuildVer;
    ATL_CREATE_WND_DATA_ *m_pCreateWndList;
    BOOL m_bDestroyHeap;
    GUID *pguidVer;
    DWORD m_dwHeaps;
    HANDLE *m_phHeaps;
    int m_nHeap;
    ATL_TERMFUNC_ELEM_ *m_pTermFuncs;
};

struct ATL_INTMAP_ENTRY_ {
    const GUID *piid;
    DWORD_PTR dw;
    ATL_CREATORARGFUNC_ pFunc;
};

struct ATL_REGMAP_ENTRY_ {
    const WCHAR *szKey;
    const WCHAR *szData;
};

struct ATL_CATMAP_ENTRY_ {
    int iType;
    const GUID *pcatid;
};

struct ATL_PROPMAP_ENTRY_ {
    const WCHAR *szDesc;
    LONG dispid;
    const GUID *pclsidPropPage;
    const GUID *piidDispatch;
    DWORD dwOffsetData;
    DWORD dwSizeData;
    USHORT vt;
};

struct WNDCLASSEXA_ {
    UINT cbSize, style;
    WNDPROC_ lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    const char *lpszMenuName;
    const char *lpszClassName;
    HICON hIconSm;
};

struct WNDCLASSEXW_ {
    UINT cbSize, style;
    WNDPROC_ lpfnWndProc;
    int cbClsExtra, cbWndExtra;
    HINSTANCE hInstance;
    HICON hIcon;
    HCURSOR hCursor;
    HBRUSH hbrBackground;
    const WCHAR *lpszMenuName;
    const WCHAR *lpszClassName;
    HICON hIconSm;
};

struct ATL_WNDCLASSINFOA_ {
    WNDCLASSEXA_ m_wc;
    const char *m_lpszOrigName;
    WNDPROC_ pWndProc;
    const char *m_lpszCursorID;
    BOOL m_bSystemCursor;
    WORD m_atom;
    char m_szAutoName[sizeof("ATL:") + sizeof(void *) * 2];
};

struct ATL_WNDCLASSINFOW_ {
    WNDCLASSEXW_ m_wc;
    const WCHAR *m_lpszOrigName;
    WNDPROC_ pWndProc;
    const WCHAR *m_lpszCursorID;
    BOOL m_bSystemCursor;
    WORD m_atom;
    WCHAR m_szAutoName[sizeof("ATL:") + sizeof(void *) * 2];
};

/* Minimal COM interfaces declared in tt_atl_com above */

/* ------------------------------------------------------------------ RGS Registrar Implementation */

bool peek_wstr_utf8(const WCHAR *w, std::string &out, bool *oom = nullptr)
{
    out.clear();
    if (!w) return false;
    std::u16string ws;
    if (!tt_peek_guest_wstr(w, ws, false, oom)) return false;
    tt::U8 u(reinterpret_cast<const WCHAR *>(ws.c_str()));
    if (!u.c_str()) {
        if (oom) *oom = true;
        return false;
    }
    size_t len = strlen(u.c_str());
    if (!tt::try_str_reserve(out, len)) {
        if (oom) *oom = true;
        return false;
    }
    out.assign(u.c_str(), len);
    return true;
}

std::string upper_ascii(std::string s)
{
    for (char &c : s) if (c >= 'a' && c <= 'z') c = (char)(c - 32);
    return s;
}

HANDLE reg_root_from_name(const std::string &name)
{
    std::string u = upper_ascii(name);
    if (u == "HKCR" || u == "HKEY_CLASSES_ROOT")   return (HANDLE)(uintptr_t)0x80000000u;
    if (u == "HKCU" || u == "HKEY_CURRENT_USER")   return (HANDLE)(uintptr_t)0x80000001u;
    if (u == "HKLM" || u == "HKEY_LOCAL_MACHINE")  return (HANDLE)(uintptr_t)0x80000002u;
    if (u == "HKU"  || u == "HKEY_USERS")          return (HANDLE)(uintptr_t)0x80000003u;
    if (u == "HKCC" || u == "HKEY_CURRENT_CONFIG") return (HANDLE)(uintptr_t)0x80000005u;
    return nullptr;
}

/* Registry helpers through advapi32 builtins */
LONG atl_reg_create(HANDLE root, const WCHAR *sub, HANDLE *out)
{
    typedef LONG (WINAPI *fn_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "advapi32", "RegCreateKeyExW");
    return fn ? fn(root, sub, 0, nullptr, 0, 0xF003Fu /* KEY_ALL_ACCESS */, nullptr, out, nullptr) : ERROR_CALL_NOT_IMPLEMENTED;
}
LONG atl_reg_open(HANDLE root, const WCHAR *sub, HANDLE *out)
{
    typedef LONG (WINAPI *fn_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "advapi32", "RegOpenKeyExW");
    return fn ? fn(root, sub, 0, 0xF003Fu, out) : ERROR_CALL_NOT_IMPLEMENTED;
}
LONG atl_reg_close(HANDLE h)
{
    typedef LONG (WINAPI *fn_t)(HANDLE);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "advapi32", "RegCloseKey");
    return fn ? fn(h) : ERROR_CALL_NOT_IMPLEMENTED;
}
LONG atl_reg_set(HANDLE h, const WCHAR *name, DWORD type, const void *data, DWORD cb)
{
    typedef LONG (WINAPI *fn_t)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "advapi32", "RegSetValueExW");
    return fn ? fn(h, name, 0, type, (const BYTE *)data, cb) : ERROR_CALL_NOT_IMPLEMENTED;
}
/* a key without subkeys; one that has some stays */
LONG atl_reg_del_key(HANDLE root, const WCHAR *sub)
{
    typedef LONG (WINAPI *fn_t)(HANDLE, const WCHAR *);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "advapi32", "RegDeleteKeyW");
    return fn ? fn(root, sub) : ERROR_CALL_NOT_IMPLEMENTED;
}
/* the two keys that ForceRemove and Delete leave; every other one goes, Software too (Win11 26100) */
bool atl_shared_key(const std::string &name) { std::string u = upper_ascii(name); return u == "CLSID" || u == "TYPELIB"; }
/* what is in a key besides its default value */
void atl_reg_holds(HANDLE h, bool *keys, bool *values)
{
    typedef LONG (WINAPI *fn_t)(HANDLE, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *);
    typedef LONG (WINAPI *qv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    static void *slot_, *qv_slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "advapi32", "RegQueryInfoKeyW");
    auto qv = (qv_t)tt_cached_builtin(&qv_slot_, "advapi32", "RegQueryValueExW");
    DWORD k = 0, v = 0;
    *keys = *values = true;   /* (unreadable: such a key is not deleted as an empty one) */
    if (!fn || !qv || fn(h, nullptr, nullptr, nullptr, &k, nullptr, nullptr, &v, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) return;
    *keys = k != 0;
    *values = v > (qv(h, nullptr, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS ? 1u : 0u);
}
LONG atl_reg_del_val(HANDLE h, const WCHAR *name)
{
    typedef LONG (WINAPI *fn_t)(HANDLE, const WCHAR *);
    static void *slot_;
    auto fn = (fn_t)tt_cached_builtin(&slot_, "advapi32", "RegDeleteValueW");
    return fn ? fn(h, name) : ERROR_CALL_NOT_IMPLEMENTED;
}
LONG atl_reg_del_tree(HANDLE root, const WCHAR *sub) { return tt_reg_delete_tree(root, (const char16_t *)sub); }

class Registrar final : public tt::Com<Registrar, IRegistrar_> {
    mutable pthread_mutex_t repl_lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<std::string, std::string> replacements_;
    struct ReplPair { std::string k, v; };

    static std::string expand_tokens(std::string_view in, const std::vector<ReplPair> &repl)
    {
        std::string out;
        if (!tt::try_str_reserve(out, in.size())) return {};
        for (size_t i = 0; i < in.size(); ) {
            if (in[i] == '%') {
                size_t j = in.find('%', i + 1);
                if (j != std::string_view::npos && j > i + 1) {
                    std::string key = upper_ascii(std::string(in.substr(i + 1, j - i - 1)));
                    auto it = std::lower_bound(repl.begin(), repl.end(), key,
                                               [](const ReplPair &a, const std::string &b) { return a.k < b; });
                    if (it != repl.end() && it->k == key) {
                        size_t need = 0;
                        if (!__builtin_add_overflow(out.size(), it->v.size(), &need) && tt::try_str_reserve(out, need))
                            out += it->v;
                        i = j + 1;
                        continue;
                    }
                }
            }
            if (out.size() == out.capacity() && !tt::try_str_reserve(out, out.size() + 1)) break;
            out.push_back(in[i++]);
        }
        return out;
    }

    struct Parser {
        std::string_view src;
        size_t pos = 0;
        const std::vector<ReplPair> *repl;
        bool do_register = true;
        std::vector<std::string> made;   /* the keys this script has created, as paths below the root */

        void skip_ws()
        {
            while (pos < src.size() && (unsigned char)src[pos] <= ' ') pos++;
        }
        bool eof() { skip_ws(); return pos >= src.size(); }

        /* false: there is none (the script ends, or a quote stays open) */
        bool read_token(std::string &tok)
        {
            skip_ws();
            tok.clear();
            if (pos >= src.size()) return false;
            if (src[pos] == '\'') {
                pos++;
                bool closed = false;
                while (pos < src.size()) {
                    if (src[pos] == '\'') {
                        if (pos + 1 < src.size() && src[pos + 1] == '\'') {
                            tok.push_back('\''); pos += 2;
                        } else {
                            pos++; closed = true; break;
                        }
                    } else {
                        tok.push_back(src[pos++]);
                    }
                }
                if (!closed) return false;
                tok = expand_tokens(tok, *repl);
                return true;
            }
            /* only white space ends a word without quotes: a {, } or = in it is part of the name, behind a {GUID} too (Win11 26100, sweep219
             * script.*.brace.*, script4.*.guid.*) */
            const size_t from = pos;
            while (pos < src.size() && (unsigned char)src[pos] > ' ') pos++;
            tok = expand_tokens(src.substr(from, pos - from), *repl);
            return !tok.empty();
        }

        HRESULT set_value(HANDLE hkey, const std::string &vname, const std::string &vtype, const std::string &vdata)
        {
            WCHAR *wn = vname.empty() ? nullptr : tt_a2w(vname.c_str(), -1, 65001);
            if (!do_register) {
                if (hkey) atl_reg_del_val(hkey, wn);
                free(wn);
                return S_OK;
            }
            if (!hkey) { free(wn); return S_OK; }
            std::string ut = upper_ascii(vtype);
            if (ut == "S") {
                WCHAR *wd = tt_a2w(vdata.c_str(), -1, 65001);
                if (wd) {
                    atl_reg_set(hkey, wn, 1 /* REG_SZ */, wd, (DWORD)(tt_wcslen(wd) + 1) * sizeof(WCHAR));
                    free(wd);
                }
            } else if (ut == "D") {
                DWORD dv = (DWORD)strtoul(vdata.c_str(), nullptr, 10);
                atl_reg_set(hkey, wn, 4 /* REG_DWORD */, &dv, sizeof(dv));
            } else if (ut == "B") {
                std::vector<BYTE> bin;
                for (size_t i = 0; i + 1 < vdata.size(); i += 2) {
                    auto hex = [](char c) -> int {
                        if (c >= '0' && c <= '9') return c - '0';
                        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                        return -1;
                    };
                    int hi = hex(vdata[i]), lo = hex(vdata[i + 1]);
                    if (hi >= 0 && lo >= 0) bin.push_back((BYTE)((hi << 4) | lo));
                }
                atl_reg_set(hkey, wn, 3 /* REG_BINARY */, bin.data(), (DWORD)bin.size());
            }
            free(wn);
            return S_OK;
        }

        /* what is behind "=": type and data; tok: the token after them */
        bool assign(HANDLE key, const std::string &vname, bool set, std::string &tok)
        {
            std::string vt, vd;
            if (!read_token(vt) || !read_token(vd)) return false;
            if (set) set_value(key, vname, vt, vd);
            return read_token(tok);
        }

        /* the names of one block, up to its }. key is null when nothing is to be done with them: below a key that is not there
         * (unregistering), below Delete (registering). What Windows 11 26100 does was recorded (270 answers, sweep219) and is kept,
         * the odd parts too: NoRemove holds for the rest of the block; unregistering deletes a key without subkeys and values
         * at once and then takes its block for names of this block; a word that begins with } ends the block */
        HRESULT block(HANDLE key, const std::string &path, int depth, size_t prev_pos = 0)
        {
            bool remove = true, missing = !key;
            std::string t;
            if (tt_stack_ends(65536) || (depth > 0 && pos <= prev_pos) || !read_token(t)) return DISP_E_EXCEPTION_;
            const size_t entry_pos = pos;
            while (t[0] != '}') {
                std::string u = upper_ascii(t);
                const bool del = u == "DELETE";
                if (del || u == "FORCEREMOVE") {
                    if (!read_token(t)) return DISP_E_EXCEPTION_;
                    if (do_register) {
                        /* one key: '' and '\' would be the parent, a path some other key */
                        if (t.empty() || t.find('\\') != t.npos) return DISP_E_EXCEPTION_;
                        if (key && !atl_shared_key(t)) if (wide w{ tt_a2w(t.c_str(), -1, 65001), free }) atl_reg_del_tree(key, w.get());
                        if (del) {
                            if (!read_token(t) || (t == "=" && !assign(nullptr, "", false, t))) return DISP_E_EXCEPTION_;
                            if (t != "{") continue;
                            if (HRESULT hr = block(nullptr, path, depth + 1, entry_pos); hr < 0) return hr;
                            if (!read_token(t)) return DISP_E_EXCEPTION_;
                            continue;
                        }
                    }
                    u = upper_ascii(t);
                }
                if (u == "NOREMOVE") {
                    remove = false;
                    if (!read_token(t)) return DISP_E_EXCEPTION_;
                    u = upper_ascii(t);
                }
                if (u == "VAL") {
                    std::string name;
                    if (!read_token(name) || !read_token(t) || t != "=" || !assign(key, name, key && (do_register || !missing), t)) return DISP_E_EXCEPTION_;
                    continue;
                }
                if (t.find('\\') != t.npos) return DISP_E_EXCEPTION_;
                const std::string name = t;
                if (name.empty() && !do_register && remove) {
                    /* Right below the root key an empty block does nothing (Win11 26100, script.StringUnregister.empty_name). Elsewhere refused, a
                     * deliberate difference: Windows deletes the key the block belongs to, for HKCU { NoRemove Software { '' { } } } all of HKCU\Software */
                    if (depth || !read_token(t) || t != "{" || !read_token(t) || t[0] != '}' || !read_token(t)) return DISP_E_EXCEPTION_;
                    continue;
                }
                HANDLE sub = nullptr;
                wide w{ tt_a2w(name.c_str(), -1, 65001), free };
                if (name.empty()) sub = missing ? nullptr : key;
                else if (key && !missing && w && atl_reg_open(key, w.get(), &sub) != ERROR_SUCCESS) {
                    sub = nullptr;
                    if (do_register && atl_reg_create(key, w.get(), &sub) == ERROR_SUCCESS && remove) made.push_back(path + name);
                }
                HRESULT hr = do_register ? make(sub, name, path, t, depth, entry_pos) : unmake(key, sub, name, w.get(), path, t, remove, missing, depth, entry_pos);
                if (sub && sub != key) atl_reg_close(sub);
                if (hr < 0) return hr;
            }
            return S_OK;
        }
        typedef std::unique_ptr<WCHAR, decltype(&free)> wide;
        /* registering: the default value and the block of a key */
        HRESULT make(HANDLE sub, const std::string &name, const std::string &path, std::string &t, int depth, size_t entry_pos)
        {
            if (!read_token(t) || (t == "=" && !assign(sub, "", !name.empty(), t))) return DISP_E_EXCEPTION_;
            if (t != "{") return S_OK;
            HRESULT hr = block(sub, name.empty() ? path : path + name + "\\", depth + 1, entry_pos);
            return hr < 0 ? hr : read_token(t) ? S_OK : DISP_E_EXCEPTION_;
        }
        /* unregistering: what the script does not name below the key stays, and the key with it */
        HRESULT unmake(HANDLE key, HANDLE sub, const std::string &name, const WCHAR *w, const std::string &path, std::string &t, bool remove, bool &missing, int depth, size_t entry_pos)
        {
            const bool was_missing = !key;
            bool keys = false, values = false;
            if (!sub) missing = true;
            else {
                atl_reg_holds(sub, &keys, &values);
                if (!keys && !values && remove) atl_reg_del_key(key, w);
            }
            const bool leaf = sub && !keys && !values;
            if (!read_token(t) || (t == "=" && !assign(nullptr, "", false, t))) return DISP_E_EXCEPTION_;
            if (leaf) return S_OK;
            const bool has_block = t[0] == '{';   /* the rest of this word is ignored; registering, {b is a key (Win11 26100, script4.*.letters_behind_the_opening_brace) */
            if (has_block) {
                if (HRESULT hr = block(sub, path, depth + 1, entry_pos); hr < 0) return hr;
                if (!read_token(t)) return DISP_E_EXCEPTION_;
                missing = was_missing;
            }
            if (!sub || !remove) return S_OK;
            atl_reg_holds(sub, &keys, &values);
            if (keys) return has_block ? S_OK : DISP_E_EXCEPTION_;
            atl_reg_del_key(key, w);
            return S_OK;
        }

        HRESULT run()
        {
            while (!eof()) {
                std::string t, b;
                HANDLE root = read_token(t) ? reg_root_from_name(t) : nullptr;
                if (!root || !read_token(b) || b[0] != '{') return DISP_E_EXCEPTION_;   /* the rest of this word is ignored (Win11 26100) */
                HRESULT hr = block(root, "", 0);
                if (hr < 0) {   /* what was made goes again, but not a NoRemove key (Win11 26100); here only that, not what was there before or was put into it since */
                    for (; !made.empty(); made.pop_back()) if (wide w{ tt_a2w(made.back().c_str(), -1, 65001), free }) atl_reg_del_key(root, w.get());
                    return hr;
                }
                made.clear();
            }
            return S_OK;
        }
    };

    HRESULT run_script(std::string_view script, bool do_register)
    {
        size_t nul = script.find('\0');
        if (nul != std::string_view::npos) script = script.substr(0, nul);   /* a script in a file can hold a NUL: it ends there (Win11 26100) */
        std::vector<ReplPair> repl_snap;
        {
            tt::SysvScopedLock lk(repl_lock_);
            if (!replacements_.empty()) {
                if (!tt::try_vec_grow(repl_snap, replacements_.size())) return E_OUTOFMEMORY;
                for (const auto &kv : replacements_) {
                    ReplPair rp;
                    if (!tt::try_str_reserve(rp.k, kv.first.size()) || !tt::try_str_reserve(rp.v, kv.second.size()))
                        return E_OUTOFMEMORY;
                    rp.k.assign(kv.first);
                    rp.v.assign(kv.second);
                    repl_snap.push_back(std::move(rp));
                }
            }
        }
        Parser p{ script, 0, &repl_snap, do_register, {} };
        return p.run();
    }

    HRESULT run_resource(const WCHAR *resFileName, const WCHAR *resId, const WCHAR *resType, bool do_register)
    {
        if (!resFileName) return E_INVALIDARG;
        typedef HMODULE (WINAPI *ll_t)(const WCHAR *, HANDLE, DWORD);
        typedef BOOL (WINAPI *fl_t)(HMODULE);
        typedef HANDLE (WINAPI *fr_t)(HMODULE, const WCHAR *, const WCHAR *);
        typedef HANDLE (WINAPI *lr_t)(HMODULE, HANDLE);
        typedef void *(WINAPI *lkr_t)(HANDLE);
        typedef DWORD (WINAPI *sr_t)(HMODULE, HANDLE);
        static void *ll_s, *fl_s, *fr_s, *lr_s, *lkr_s, *sr_s;
        auto ll  = (ll_t)tt_cached_builtin(&ll_s, "kernel32", "LoadLibraryExW");
        auto fl  = (fl_t)tt_cached_builtin(&fl_s, "kernel32", "FreeLibrary");
        auto fr  = (fr_t)tt_cached_builtin(&fr_s, "kernel32", "FindResourceW");
        auto lr  = (lr_t)tt_cached_builtin(&lr_s, "kernel32", "LoadResource");
        auto lkr = (lkr_t)tt_cached_builtin(&lkr_s, "kernel32", "LockResource");
        auto sr  = (sr_t)tt_cached_builtin(&sr_s, "kernel32", "SizeofResource");
        if (!ll || !fr || !lr || !lkr || !sr) return E_FAIL;
        HMODULE mod = ll(resFileName, nullptr, 0x00000002u /* LOAD_LIBRARY_AS_DATAFILE */);
        if (!mod) return (HRESULT)0x80070002u;
        HANDLE hrsrc = fr(mod, resId, resType);
        if (!hrsrc) { if (fl) fl(mod); return (HRESULT)0x80070715u; }
        DWORD sz = sr(mod, hrsrc);
        HANDLE hgl = lr(mod, hrsrc);
        const char *ptr = hgl ? (const char *)lkr(hgl) : nullptr;
        tt::TryBuf script;
        if (ptr && sz) {
            if (!script.resize(sz)) { if (fl) fl(mod); return E_OUTOFMEMORY; }
            if (!tt_peek_copy(script.data(), ptr, sz)) { if (fl) fl(mod); return E_POINTER; }
        }
        if (fl) fl(mod);
        return run_script(std::string_view(script.data() ? script.data() : "", script.size()), do_register);
    }

public:
    ~Registrar() { pthread_mutex_destroy(&repl_lock_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IRegistrar_, &IID_IRegistrarBase_ });
    }
    HRESULT WINAPI AddReplacement(const WCHAR *key, const WCHAR *item) override
    {
        if (!key || !item) return E_INVALIDARG;
        std::string k, v;
        bool oom = false;
        if (!peek_wstr_utf8(key, k, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        k = upper_ascii(std::move(k));
        if (!peek_wstr_utf8(item, v, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        tt::SysvScopedLock lk(repl_lock_);
        auto it = replacements_.find(k);
        if (it != replacements_.end()) {
            it->second = std::move(v);
            return S_OK;
        }
        if (!tt::try_alloc_probe(sizeof(std::pair<const std::string, std::string>) + 64))
            return E_OUTOFMEMORY;
        replacements_.emplace(std::move(k), std::move(v));
        return S_OK;
    }
    HRESULT WINAPI ClearReplacements() override
    {
        std::map<std::string, std::string> old;
        {
            tt::SysvScopedLock lk(repl_lock_);
            old.swap(replacements_);
        }
        return S_OK;
    }
    HRESULT WINAPI ResourceRegisterSz(const WCHAR *resFileName, const WCHAR *szID, const WCHAR *szType) override
    { return run_resource(resFileName, szID, szType, true); }
    HRESULT WINAPI ResourceUnregisterSz(const WCHAR *resFileName, const WCHAR *szID, const WCHAR *szType) override
    { return run_resource(resFileName, szID, szType, false); }
    static HRESULT read_rgs_file(const WCHAR *fileName, tt::TryBuf &out)
    {
        out = tt::TryBuf();
        std::u16string fn;
        bool oom = false;
        if (!tt_peek_guest_wstr(fileName, fn, false, &oom))
            return oom ? E_OUTOFMEMORY : E_POINTER;
        tt::U8 u(reinterpret_cast<const WCHAR *>(fn.c_str()));
        if (!u.c_str()) return E_OUTOFMEMORY;
        char *up = tt_win_to_unix(u.c_str());
        if (!up) return (HRESULT)0x80070002u;
        int fd = tt_open_eintr(up, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        free(up);
        if (fd < 0) return (HRESULT)0x80070002u;
        struct stat st{};
        if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
            ::close(fd);
            return (HRESULT)0x80070005u;
        }
        constexpr size_t kChunk = 65536;
        std::unique_ptr<char[]> buf(new (std::nothrow) char[kChunk]);
        if (!buf) { ::close(fd); return E_OUTOFMEMORY; }
        for (;;) {
            ssize_t r = tt_read_some_fd(fd, buf.get(), kChunk);
            if (r < 0) { ::close(fd); return E_FAIL; }
            if (r == 0) break;
            if (!out.append(buf.get(), (size_t)r)) { ::close(fd); return E_OUTOFMEMORY; }
        }
        ::close(fd);
        return S_OK;
    }
    HRESULT WINAPI FileRegister(const WCHAR *fileName) override
    {
        if (!fileName) return E_INVALIDARG;
        tt::TryBuf s;
        HRESULT hr = read_rgs_file(fileName, s);
        if (hr < 0) return hr;
        return run_script(std::string_view(s.data() ? s.data() : "", s.size()), true);
    }
    HRESULT WINAPI FileUnregister(const WCHAR *fileName) override
    {
        if (!fileName) return E_INVALIDARG;
        tt::TryBuf s;
        HRESULT hr = read_rgs_file(fileName, s);
        if (hr < 0) return hr;
        return run_script(std::string_view(s.data() ? s.data() : "", s.size()), false);
    }
    HRESULT WINAPI StringRegister(const WCHAR *data) override
    {
        if (!data) return E_INVALIDARG;
        std::string s;
        bool oom = false;
        if (!peek_wstr_utf8(data, s, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        return run_script(s, true);
    }
    HRESULT WINAPI StringUnregister(const WCHAR *data) override
    {
        if (!data) return E_INVALIDARG;
        std::string s;
        bool oom = false;
        if (!peek_wstr_utf8(data, s, &oom)) return oom ? E_OUTOFMEMORY : E_POINTER;
        return run_script(s, false);
    }
    HRESULT WINAPI ResourceRegister(const WCHAR *resFileName, UINT nID, const WCHAR *szType) override
    { return run_resource(resFileName, (const WCHAR *)(uintptr_t)(WORD)nID, szType, true); }
    HRESULT WINAPI ResourceUnregister(const WCHAR *resFileName, UINT nID, const WCHAR *szType) override
    { return run_resource(resFileName, (const WCHAR *)(uintptr_t)(WORD)nID, szType, false); }
};

class RegistrarFactory final : public tt::Com<RegistrarFactory, IClassFactory_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IClassFactory });
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *pUnkOuter, const GUID &riid, void **ppv) override
    {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID target{};
        if (!tt_probe_guid_ref(riid, &target)) return E_INVALIDARG;
        if (pUnkOuter) return CLASS_E_NOAGGREGATION;
        auto *reg = new (std::nothrow) Registrar();
        if (!reg) return E_OUTOFMEMORY;
        HRESULT hr = reg->QueryInterface(target, ppv);
        reg->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

HRESULT create_registrar(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID target{};
    if (!tt_probe_guid_ref(iid, &target)) return E_POINTER;
    auto *reg = new (std::nothrow) Registrar();
    if (!reg) return E_OUTOFMEMORY;
    HRESULT hr = reg->QueryInterface(target, out);
    reg->Release();
    return hr;
}
TT_COM_CLASS(atl_registrar, CLSID_Registrar_, create_registrar);

/* ------------------------------------------------------------------ ActiveX Host Container */

pthread_mutex_t g_ax_lock = PTHREAD_MUTEX_INITIALIZER;
struct AxHostRecord {
    tt::ComBoxNode<tt::IUnknown> *host = nullptr;
    tt::ComBoxNode<tt::IUnknown> *control = nullptr;
};
std::map<HWND, AxHostRecord> g_ax_hosts;
uint32_t g_ax_hosts_live = 0;
WORD g_ax_win_atom = 0;

static void release_ax_node(void *x)
{
    if (x && !tt_unwind_ending) static_cast<tt::ComBoxNode<tt::IUnknown> *>(x)->release();
}

class AxHostWindow final : public tt::Com<AxHostWindow, IAxWinHostWindow_> {
    struct ClientSiteImpl final : IOleClientSite_ {
        AxHostWindow *owner_;
        explicit ClientSiteImpl(AxHostWindow *owner) : owner_(owner) {}
        HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
        {
            return owner_->QueryInterface(iid, out);
        }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI SaveObject() override { return S_OK; }
        HRESULT WINAPI GetMoniker(DWORD, DWORD, void **) override
        {
            /* Win11 26100 (S150-RP-25): CAxHostWindow::GetMoniker returns E_NOTIMPL without modifying *ppmk. */
            return E_NOTIMPL;
        }
        HRESULT WINAPI GetContainer(void **ppContainer) override
        {
            if (!tt::com_clear(ppContainer)) return E_POINTER;
            return E_NOINTERFACE;
        }
        HRESULT WINAPI ShowObject() override { return S_OK; }
        HRESULT WINAPI OnShowWindow(BOOL) override { return S_OK; }
        HRESULT WINAPI RequestNewObjectLayout() override
        {
            /* Win11 26100 (S150-RP-25): CAxHostWindow::RequestNewObjectLayout returns E_NOTIMPL. */
            return E_NOTIMPL;
        }
    };

    LONG own_refs_ = 1;
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    HWND hwnd_ = nullptr;
    tt::ComBoxNode<tt::IUnknown> *control_ = nullptr;
    tt::ComBoxNode<tt::IUnknown> *ext_disp_ = nullptr;
    tt::ComBoxNode<tt::IUnknown> *ext_ui_ = nullptr;
    ClientSiteImpl client_site_;
public:
    explicit AxHostWindow(HWND hwnd) : hwnd_(hwnd), client_site_(this) {}
    ~AxHostWindow() { pthread_mutex_destroy(&mu_); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<AxHostWindow *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (tt::ComBoxNode<tt::IUnknown> *c = self->control_) {
            self->control_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            c->release();
        }
        if (tt::ComBoxNode<tt::IUnknown> *d = self->ext_disp_) {
            self->ext_disp_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            d->release();
        }
        if (tt::ComBoxNode<tt::IUnknown> *u = self->ext_ui_) {
            self->ext_ui_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            u->release();
        }
        retry.end();
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT set_control(tt::IUnknown *ctrl)
    {
        tt::SelfPin<AxHostWindow> self_pin(this);
        tt::ComBoxNode<tt::IUnknown> *next = nullptr;
        if (ctrl) {
            next = tt::ComBoxNode<tt::IUnknown>::retain(ctrl);
            if (!next) return E_OUTOFMEMORY;
        }
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = control_; control_ = next; }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI __attribute__((no_stack_protector)) QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IOleClientSite_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IOleClientSite_ *>(&client_site_),
                                         static_cast<IAxWinHostWindow_ *>(this));
        }
        return qi(g, out, { &IID_IAxWinHostWindow_ });
    }
    HRESULT WINAPI CreateControl(const WCHAR *lpTricsData, HWND hWnd, IStream_ *pStream) override
    {
        return CreateControlEx(lpTricsData, hWnd, pStream, nullptr, IID_IUnknown, nullptr);
    }
    HRESULT WINAPI CreateControlEx(const WCHAR *lpTricsData, HWND hWnd, IStream_ *pStream,
                                   tt::IUnknown **ppUnk, const GUID &iidAdvise, tt::IUnknown *punkSink) override
    {
        (void)pStream; (void)iidAdvise; (void)punkSink;
        if (!lpTricsData || !hWnd) return E_INVALIDARG;
        if (ppUnk && !tt::com_clear(ppUnk)) return E_POINTER;
        tt::SelfPin<AxHostWindow> self_pin(this);
        typedef HRESULT (WINAPI *cs_t)(const WCHAR *, GUID *);
        typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
        static void *cs_s, *cp_s, *cci_s;
        auto cs  = (cs_t)tt_cached_builtin(&cs_s, "ole32", "CLSIDFromString");
        auto cp  = (cs_t)tt_cached_builtin(&cp_s, "ole32", "CLSIDFromProgID");
        auto cci = (cci_t)tt_cached_builtin(&cci_s, "ole32", "CoCreateInstance");
        GUID clsid = {};
        HRESULT hr = E_FAIL;
        if (cs && cs(lpTricsData, &clsid) == S_OK) hr = S_OK;
        else if (cp && cp(lpTricsData, &clsid) == S_OK) hr = S_OK;
        if (hr < 0) return hr;
        tt::IUnknown *ctrl = nullptr;
        hr = cci ? cci(&clsid, nullptr, 0x17 /* CLSCTX_ALL */, &IID_IUnknown, (void **)&ctrl) : E_FAIL;
        if (hr < 0 || !ctrl) return hr < 0 ? hr : E_FAIL;
        if (!tt_probe_com_iface(ctrl, 3, true)) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(ctrl, [](void *p) { tt::com_release_safe((tt::IUnknown *)p); });
        hr = AttachControl(ctrl, hWnd);
        if (hr >= 0 && ppUnk) {
            if (!tt::com_addref_safe(ctrl)) {
                hr = E_FAIL;
            } else if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppUnk), ctrl)) {
                tt::com_release_safe(ctrl);
                hr = E_POINTER;
            }
        }
        return hr;
    }
    HRESULT WINAPI AttachControl(tt::IUnknown *pUnkControl, HWND hWnd) override
    {
        if (!tt_probe_com_iface(pUnkControl, 3, true)) return E_INVALIDARG;
        tt::SelfPin<AxHostWindow> self_pin(this);
        { tt::SysvScopedLock lk(mu_); hwnd_ = hWnd; }
        HRESULT shr = set_control(pUnkControl);
        if (shr < 0) return shr;
        /* no window: no WM_NCDESTROY would ever break a control <-> client site cycle, so none is made (H2) */
        if (!hWnd) return S_FALSE;
        IOleObject_ *ole = nullptr;
        HRESULT qhr = E_NOINTERFACE;
        if (tt_probe_com_iface(pUnkControl, 3, true)) qhr = atl_qi(pUnkControl, IID_IOleObject_, (void **)&ole);
        if (qhr == S_OK && ole) {
            tt::UnwindUndo ole_u(ole, [](void *x) { tt::com_release_safe(static_cast<IOleObject_ *>(x)); });
            if (tt_probe_com_iface(ole, 4, true)) { tt::AppCall app; ole->SetClientSite(static_cast<IOleClientSite_ *>(&client_site_)); }
            /* Win11 26100 (S150-RP-25): AtlAxAttachControl queries IOleObject::GetExtent(DVASPECT_CONTENT). */
            if (tt_probe_com_slots(ole, {18}, true)) {
                auto *hm = (SIZEL_ *)tt_heap_alloc(sizeof(SIZEL_), true);
                if (hm) {
                    tt::UnwindUndo hm_u(hm, tt_heap_free);
                    { tt::AppCall app; ole->GetExtent(1 /* DVASPECT_CONTENT */, hm); }
                    hm_u.end();
                    tt_heap_free(hm);
                }
            }
            ole_u.end();
            tt::com_release_safe(ole);
        }
        AddRef();
        auto *new_host = tt::ComBoxNode<tt::IUnknown>::adopt(static_cast<tt::IUnknown *>(this));
        if (!new_host) return E_OUTOFMEMORY;
        tt::UnwindUndo nh_u(new_host, release_ax_node);
        auto *new_ctrl = tt::ComBoxNode<tt::IUnknown>::retain(pUnkControl);
        if (!new_ctrl) {
            nh_u.end();
            new_host->release();
            return E_OUTOFMEMORY;
        }
        tt::ComBoxNode<tt::IUnknown> *old_host = nullptr;
        tt::ComBoxNode<tt::IUnknown> *old_ctrl = nullptr;
        bool oom = false;
        {
            tt::SysvScopedLock lk(g_ax_lock);
            auto it = g_ax_hosts.find(hWnd);
            if (it != g_ax_hosts.end()) {
                old_host = it->second.host;
                old_ctrl = it->second.control;
                it->second.host = new_host;
                it->second.control = new_ctrl;
                __atomic_store_n(&g_ax_hosts_live, 1u, __ATOMIC_RELEASE);
            } else if (!tt::try_alloc_probe(sizeof(std::pair<const HWND, AxHostRecord>) + 64)) {
                oom = true;
            } else {
                auto &rec = g_ax_hosts[hWnd];
                rec.host = new_host;
                rec.control = new_ctrl;
                __atomic_store_n(&g_ax_hosts_live, 1u, __ATOMIC_RELEASE);
            }
        }
        if (oom) {
            new_ctrl->release();
            nh_u.end();
            new_host->release();
            return E_OUTOFMEMORY;
        }
        nh_u.end();
        tt::UnwindUndo oh_u(old_host, release_ax_node);
        tt::UnwindUndo oc_u(old_ctrl, release_ax_node);
        /* the control replaced on this window lets go of its site, as at WM_NCDESTROY (H2) */
        if (old_ctrl && old_ctrl->ptr != pUnkControl && tt_probe_com_iface(old_ctrl->ptr, 3, true)) {
            IOleObject_ *old_ole = nullptr;
            qhr = atl_qi(old_ctrl->ptr, IID_IOleObject_, (void **)&old_ole);
            if (qhr == S_OK && old_ole) {
                tt::UnwindUndo oole_u(old_ole, [](void *x) { tt::com_release_safe(static_cast<IOleObject_ *>(x)); });
                if (tt_probe_com_iface(old_ole, 4, true)) { tt::AppCall app; old_ole->SetClientSite(nullptr); }
                oole_u.end();
                tt::com_release_safe(old_ole);
            }
        }
        oc_u.end();
        if (old_ctrl) old_ctrl->release();
        oh_u.end();
        if (old_host) old_host->release();
        return S_OK;
    }
    HRESULT WINAPI QueryControl(const GUID &riid, void **ppvObject) override
    {
        if (!tt::com_clear(ppvObject)) return E_POINTER;
        GUID target{};
        if (!tt_probe_guid_ref(riid, &target)) return E_INVALIDARG;
        tt::ComBoxNode<tt::IUnknown> *c = nullptr;
        {
            tt::SysvScopedLock lk(mu_);
            c = control_;
            if (c) c->pin();
        }
        if (!c) return E_NOINTERFACE;
        tt::UnwindUndo c_u(c, release_ax_node);
        void *tmp = nullptr;
        HRESULT hr = tt::com_qi_guest(c->ptr, target, &tmp);
        if (hr >= 0) {
            if (!tt::com_poke_ptr_ms(ppvObject, tmp)) {
                if (tmp) tt::com_release_safe(static_cast<tt::IUnknown *>(tmp));
                hr = E_POINTER;
            }
        }
        c_u.end();
        c->release();
        return hr;
    }
    HRESULT WINAPI SetExternalDispatch(void *pDisp) override
    {
        auto *u = (tt::IUnknown *)pDisp;
        if (u && !tt_probe_com_iface(u, 3, true)) return E_INVALIDARG;
        tt::SelfPin<AxHostWindow> self_pin(this);
        tt::ComBoxNode<tt::IUnknown> *next = nullptr;
        if (u) {
            next = tt::ComBoxNode<tt::IUnknown>::retain(u);
            if (!next) return E_OUTOFMEMORY;
        }
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = ext_disp_; ext_disp_ = next; }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI SetExternalUIHandler(void *pDisp) override
    {
        auto *u = (tt::IUnknown *)pDisp;
        if (u && !tt_probe_com_iface(u, 3, true)) return E_INVALIDARG;
        tt::SelfPin<AxHostWindow> self_pin(this);
        tt::ComBoxNode<tt::IUnknown> *next = nullptr;
        if (u) {
            next = tt::ComBoxNode<tt::IUnknown>::retain(u);
            if (!next) return E_OUTOFMEMORY;
        }
        tt::ComBoxNode<tt::IUnknown> *old = nullptr;
        { tt::SysvScopedLock lk(mu_); old = ext_ui_; ext_ui_ = next; }
        if (old) old->release();
        return S_OK;
    }
};

struct CREATESTRUCTW_ {
    void *lpCreateParams;
    HINSTANCE hInstance;
    HMENU hMenu;
    HWND hwndParent;
    int cy, cx, y, x;
    LONG style;
    const WCHAR *lpszName;
    const WCHAR *lpszClass;
    DWORD dwExStyle;
};
static_assert(sizeof(CREATESTRUCTW_) == (TT_64 ? 80 : 48), "CREATESTRUCTW ABI");
static_assert(offsetof(CREATESTRUCTW_, lpszName) == (TT_64 ? 56 : 36), "CREATESTRUCTW.lpszName ABI");

UINT g_wm_atl_get_host = 0;
UINT g_wm_atl_get_control = 0;

void ensure_atl_msgs()
{
    if (__atomic_load_n(&g_wm_atl_get_host, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&g_wm_atl_get_control, __ATOMIC_ACQUIRE))
        return;
    typedef UINT (WINAPI *rwm_t)(const WCHAR *);
    static void *s;
    auto rwm = (rwm_t)tt_cached_builtin(&s, "user32", "RegisterWindowMessageW");
    if (!rwm) return;
    static const WCHAR m_host[] = { 'W','M','_','A','T','L','G','E','T','H','O','S','T',0 };
    static const WCHAR m_ctrl[] = { 'W','M','_','A','T','L','G','E','T','C','O','N','T','R','O','L',0 };
    UINT h = rwm(m_host);
    UINT c = rwm(m_ctrl);
    if (h) __atomic_store_n(&g_wm_atl_get_host, h, __ATOMIC_RELEASE);
    if (c) __atomic_store_n(&g_wm_atl_get_control, c, __ATOMIC_RELEASE);
}

static WINAPI LRESULT atl_ax_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x0001 /* WM_CREATE */ && lp) {
        CREATESTRUCTW_ cs{};
        WCHAR ch0 = 0;
        if (tt_peek_copy(&cs, (const void *)lp, sizeof cs) && cs.lpszName && tt_peek_u16(cs.lpszName, &ch0) && ch0) {
            if (auto *host = new (std::nothrow) AxHostWindow(hwnd)) {
                tt::UnwindUndo host_u(host, [](void *x) { static_cast<AxHostWindow *>(x)->Release(); });
                host->CreateControlEx(cs.lpszName, hwnd, nullptr, nullptr, IID_IUnknown, nullptr);
                host_u.end();
                host->Release();
            }
        }
    }
    ensure_atl_msgs();
    UINT wm_host = __atomic_load_n(&g_wm_atl_get_host, __ATOMIC_ACQUIRE);
    UINT wm_ctrl = __atomic_load_n(&g_wm_atl_get_control, __ATOMIC_ACQUIRE);
    if (wm_host && msg == wm_host) {
        tt::ComBoxNode<tt::IUnknown> *host = nullptr;
        {
            tt::SysvScopedLock lk(g_ax_lock);
            auto it = g_ax_hosts.find(hwnd);
            if (it != g_ax_hosts.end() && it->second.host) {
                host = it->second.host;
                host->pin();
            }
        }
        if (!host) return 0;
        tt::CallRefs refs;
        tt::IUnknown *p = nullptr;
        {
            tt::ComBoxPin<tt::IUnknown> host_pin(host);
            p = host->ptr;
            if (!tt::com_addref_safe(p)) p = nullptr;
            else refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
        }
        if (p) refs.give(p);
        return (LRESULT)p;
    }
    if (wm_ctrl && msg == wm_ctrl) {
        tt::ComBoxNode<tt::IUnknown> *ctrl = nullptr;
        {
            tt::SysvScopedLock lk(g_ax_lock);
            auto it = g_ax_hosts.find(hwnd);
            if (it != g_ax_hosts.end() && it->second.control) {
                ctrl = it->second.control;
                ctrl->pin();
            }
        }
        if (!ctrl) return 0;
        tt::CallRefs refs;
        tt::IUnknown *p = nullptr;
        {
            tt::ComBoxPin<tt::IUnknown> ctrl_pin(ctrl);
            p = ctrl->ptr;
            if (!tt::com_addref_safe(p)) p = nullptr;
            else refs.hold(p, [](void *x) { tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
        }
        if (p) refs.give(p);
        return (LRESULT)p;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        tt::ComBoxNode<tt::IUnknown> *ctrl = nullptr;
        tt::ComBoxNode<tt::IUnknown> *host = nullptr;
        {
            tt::SysvScopedLock lk(g_ax_lock);
            auto it = g_ax_hosts.find(hwnd);
            if (it != g_ax_hosts.end()) {
                ctrl = it->second.control;
                host = it->second.host;
                g_ax_hosts.erase(it);
                __atomic_store_n(&g_ax_hosts_live, g_ax_hosts.empty() ? 0u : 1u, __ATOMIC_RELEASE);
            }
        }
        tt::UnwindUndo host_u(host, release_ax_node);
        tt::UnwindUndo ctrl_u(ctrl, release_ax_node);
        if (ctrl && tt_probe_com_iface(ctrl->ptr, 3, true)) {
            IOleObject_ *ole = nullptr;
            HRESULT qhr = atl_qi(ctrl->ptr, IID_IOleObject_, (void **)&ole);
            if (qhr == S_OK && ole) {
                tt::UnwindUndo ole_u(ole, [](void *x) { tt::com_release_safe(static_cast<IOleObject_ *>(x)); });
                if (tt_probe_com_iface(ole, 4, true)) { tt::AppCall app; ole->SetClientSite(nullptr); }
                ole_u.end();
                tt::com_release_safe(ole);
            }
        }
        ctrl_u.end();
        if (ctrl) ctrl->release();
        host_u.end();
        if (host) host->release();
    }
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    static void *slot_;
    auto dwp = (dwp_t)tt_cached_builtin(&slot_, "user32", "DefWindowProcW");
    return dwp ? dwp(hwnd, msg, wp, lp) : 0;
}
/* this helper window's procedure as a program reads it (GetWindowLongPtr): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("atl", wndproc_atlax, (void *)atl_ax_wndproc)

static void detach_ax_control_site(tt::ComBoxNode<tt::IUnknown> *ctrl)
{
    if (!ctrl || !tt_probe_com_iface(ctrl->ptr, 3, true)) return;
    IOleObject_ *ole = nullptr;
    HRESULT qhr = atl_qi(ctrl->ptr, IID_IOleObject_, (void **)&ole);
    if (qhr == S_OK && ole) {
        tt::UnwindUndo ole_u(ole, [](void *x) { tt::com_release_safe(static_cast<IOleObject_ *>(x)); });
        if (tt_probe_com_iface(ole, 4, true)) { tt::AppCall app; ole->SetClientSite(nullptr); }
        ole_u.end();
        tt::com_release_safe(ole);
    }
}

} /* anonymous namespace */

extern "C" void tt_atl_window_destroyed(HWND h)
{
    if (!h || !__atomic_load_n(&g_ax_hosts_live, __ATOMIC_ACQUIRE)) return;
    AxHostRecord drop{};
    {
        tt::SysvScopedLock lk(g_ax_lock);
        auto it = g_ax_hosts.find(h);
        if (it != g_ax_hosts.end()) {
            drop = it->second;
            g_ax_hosts.erase(it);
            __atomic_store_n(&g_ax_hosts_live, g_ax_hosts.empty() ? 0u : 1u, __ATOMIC_RELEASE);
        }
    }
    tt::UnwindUndo host_u(drop.host, release_ax_node);
    tt::UnwindUndo ctrl_u(drop.control, release_ax_node);
    /* Win11 26100 (S150-RP-25): DestroyWindow detaches the control's client site even on non-AtlAxWin HWNDs. */
    detach_ax_control_site(drop.control);
    ctrl_u.end();
    if (drop.control) drop.control->release();
    host_u.end();
    if (drop.host) drop.host->release();
}

/* ------------------------------------------------------------------ ATL Core COM Helpers */

static WINAPI HRESULT tt_AtlAdvise(tt::IUnknown *pUnkCP, tt::IUnknown *pUnk, const GUID *iid, DWORD *pdw)
{
    GUID target_iid{};
    if (!tt_probe_com_iface(pUnkCP, 3, true) || !tt_probe_com_iface(pUnk, 3, true) || !tt_probe_read_guid(iid, &target_iid) || !pdw) return E_INVALIDARG;
    if (!tt_mem_writable(pdw, sizeof(*pdw))) return E_POINTER;
    IConnectionPointContainer_ *cpc = nullptr;
    HRESULT hr = atl_qi(pUnkCP, IID_IConnectionPointContainer_, (void **)&cpc);
    if (hr < 0 || !cpc) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(cpc, [](void *p) { tt::com_release_safe((IConnectionPointContainer_ *)p); });
    if (!tt_probe_com_iface(cpc, 5, true)) return E_NOINTERFACE;
    tt::StackGuid sg(target_iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::GuestScratch<IConnectionPoint_ *> cp_sc;
    if (!cp_sc) return E_OUTOFMEMORY;
    *cp_sc.get() = nullptr;
    { tt::AppCall app; hr = cpc->FindConnectionPoint(sg, cp_sc.get()); }
    IConnectionPoint_ *cp = *cp_sc.get();
    if (cp) refs.hold(cp, [](void *p) { tt::com_release_safe((IConnectionPoint_ *)p); });
    refs.undo(cpc);
    if (hr < 0 || !cp) return hr < 0 ? hr : CONNECT_E_NOCONNECTION_;
    if (!tt_probe_com_iface(cp, 6, true)) return CONNECT_E_NOCONNECTION_;
    tt::GuestScratch<DWORD> cookie_sc;
    if (!cookie_sc) return E_OUTOFMEMORY;
    *cookie_sc.get() = 0;
    { tt::AppCall app; hr = cp->Advise(pUnk, cookie_sc.get()); }
    if (hr >= 0) {
        DWORD cookie = *cookie_sc.get();
        if (!tt::com_poke_u32_ms(pdw, cookie)) {
            if (tt_probe_com_iface(cp, 7, true)) { tt::AppCall app; cp->Unadvise(cookie); }
            return E_POINTER;
        }
    }
    return hr;
}

static WINAPI HRESULT tt_AtlUnadvise(tt::IUnknown *pUnkCP, const GUID *iid, DWORD dw)
{
    GUID target_iid{};
    if (!tt_probe_com_iface(pUnkCP, 3, true) || !tt_probe_read_guid(iid, &target_iid)) return E_INVALIDARG;
    IConnectionPointContainer_ *cpc = nullptr;
    HRESULT hr = atl_qi(pUnkCP, IID_IConnectionPointContainer_, (void **)&cpc);
    if (hr < 0 || !cpc) return hr < 0 ? hr : E_NOINTERFACE;
    tt::CallRefs refs;
    refs.hold(cpc, [](void *p) { tt::com_release_safe((IConnectionPointContainer_ *)p); });
    if (!tt_probe_com_iface(cpc, 5, true)) return E_NOINTERFACE;
    tt::StackGuid sg(target_iid);
    if (!sg) return E_OUTOFMEMORY;
    tt::GuestScratch<IConnectionPoint_ *> cp_sc;
    if (!cp_sc) return E_OUTOFMEMORY;
    *cp_sc.get() = nullptr;
    { tt::AppCall app; hr = cpc->FindConnectionPoint(sg, cp_sc.get()); }
    IConnectionPoint_ *cp = *cp_sc.get();
    if (cp) refs.hold(cp, [](void *p) { tt::com_release_safe((IConnectionPoint_ *)p); });
    refs.undo(cpc);
    if (hr < 0 || !cp) return hr < 0 ? hr : CONNECT_E_NOCONNECTION_;
    if (!tt_probe_com_iface(cp, 7, true)) return CONNECT_E_NOCONNECTION_;
    { tt::AppCall app; hr = cp->Unadvise(dw); }
    return hr;
}

static WINAPI tt::IUnknown *tt_AtlComPtrAssign(tt::IUnknown **pp, tt::IUnknown *lp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return nullptr;
    if (lp && !tt_probe_com_iface(lp, 3, true)) return nullptr;
    if (lp) { tt::AppCall app; lp->AddRef(); }
    tt::UnwindUndo lp_u(lp, [](void *p) { if (p) tt::com_release_safe((tt::IUnknown *)p); });
    void *old_raw = nullptr;
    if (!tt_peek_ptr(pp, &old_raw)) {
        lp_u.end();
        tt::com_release_safe(lp);
        return nullptr;
    }
    auto *old = static_cast<tt::IUnknown *>(old_raw);
    if (old) tt::com_release_safe(old);
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), lp)) {
        lp_u.end();
        tt::com_release_safe(lp);
        return nullptr;
    }
    lp_u.end();
    return lp;
}

static WINAPI tt::IUnknown *tt_AtlComQIPtrAssign(tt::IUnknown **pp, tt::IUnknown *lp, const GUID *riid)
{
    if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return nullptr;
    void *old_raw = nullptr;
    if (!tt_peek_ptr(pp, &old_raw)) return nullptr;
    auto *old = static_cast<tt::IUnknown *>(old_raw);
    if (!tt::com_clear(pp)) return nullptr;
    tt::UnwindUndo old_u(old, [](void *p) { if (p) tt::com_release_safe((tt::IUnknown *)p); });
    void *res = nullptr;
    if (lp && tt_probe_com_iface(lp, 3, true)) {
        GUID target_iid{};
        if (tt_probe_read_guid(riid, &target_iid)) {
            void *tmp = nullptr;
            HRESULT qhr = tt::com_qi_guest(lp, target_iid, &tmp);
            if (qhr >= 0 && tmp) {
                if (tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), tmp))
                    res = tmp;
                else
                    tt::com_release_safe(static_cast<tt::IUnknown *>(tmp));
            }
        }
    }
    old_u.end();
    if (old) tt::com_release_safe(old);
    return static_cast<tt::IUnknown *>(res);
}

static WINAPI HRESULT tt_AtlInternalQueryInterface(void *pThis, const ATL_INTMAP_ENTRY_ *pEntries, const GUID *iid, void **ppvObject)
{
    if (!pThis || !pEntries || !tt_mem_readable(pEntries, sizeof(*pEntries))) return E_INVALIDARG;
    if (!tt::com_clear(ppvObject)) return E_POINTER;
    GUID target_iid{};
    if (!tt_probe_read_guid(iid, &target_iid)) return E_INVALIDARG;

    if (target_iid == IID_IUnknown) {
        ATL_INTMAP_ENTRY_ first{};
        if (!tt_peek_copy(&first, pEntries, sizeof(first))) return E_INVALIDARG;
        auto *unk = (tt::IUnknown *)((BYTE *)pThis + first.dw);
        if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
        { tt::AppCall app; unk->AddRef(); }
        if (!tt::com_poke_ptr_ms(ppvObject, unk)) {
            tt::com_release_safe(unk);
            return E_POINTER;
        }
        return S_OK;
    }
    for (const ATL_INTMAP_ENTRY_ *e = pEntries;; e++) {
        ATL_INTMAP_ENTRY_ ent{};
        if (!tt_peek_copy(&ent, e, sizeof(ent))) return E_INVALIDARG;
        if (!ent.pFunc) break;
        bool blind = (ent.piid == nullptr);
        GUID ent_iid{};
        if (!blind && !tt_probe_read_guid(ent.piid, &ent_iid)) return E_INVALIDARG;
        if (blind || ent_iid == target_iid) {
            if ((uintptr_t)ent.pFunc == 1u /* _ATL_SIMPLEMAPENTRY */) {
                auto *unk = (tt::IUnknown *)((BYTE *)pThis + ent.dw);
                if (!tt_probe_com_iface(unk, 3, true)) return E_INVALIDARG;
                { tt::AppCall app; unk->AddRef(); }
                if (!tt::com_poke_ptr_ms(ppvObject, unk)) {
                    tt::com_release_safe(unk);
                    return E_POINTER;
                }
                return S_OK;
            }
            if (!tt_code_callable((const void *)ent.pFunc)) return E_INVALIDARG;
            HRESULT hr;
            { tt::AppCall app; hr = ent.pFunc(pThis, iid, ppvObject, ent.dw); }
            if (hr == S_OK || (!blind && hr < 0)) return hr;
        }
    }
    return E_NOINTERFACE;
}

static WINAPI HRESULT tt_AtlFreeMarshalStream(IStream_ *pStream)
{
    if (!pStream) return S_OK;
    if (!tt_probe_com_iface(pStream, 3, true)) return E_INVALIDARG;
    typedef HRESULT (WINAPI *crm_t)(IStream_ *);
    static void *slot_;
    auto crm = (crm_t)tt_cached_builtin(&slot_, "ole32", "CoReleaseMarshalData");
    if (crm) crm(pStream);
    tt::com_release_safe(pStream);
    return S_OK;
}

static WINAPI __attribute__((no_stack_protector)) HRESULT tt_AtlMarshalPtrInProc(tt::IUnknown *pUnk, const GUID *iid, IStream_ **ppStream)
{
    if (!tt::com_clear(ppStream)) return E_POINTER;
    GUID target_iid{};
    if (!pUnk || !tt_probe_read_guid(iid, &target_iid)) return E_INVALIDARG;
    if (tt_com_apartment() < 0) {
        tt_set_last_error(0);
        return (HRESULT)0x800401F0 /* CO_E_NOTINITIALIZED */;
    }
    if (!tt_probe_com_iface(pUnk, 3, true)) return E_INVALIDARG;
    typedef HRESULT (WINAPI *cm_t)(const GUID *, tt::IUnknown *, IStream_ **);
    static void *slot_;
    auto cm = (cm_t)tt_cached_builtin(&slot_, "ole32", "CoMarshalInterThreadInterfaceInStream");
    if (!cm) return E_NOTIMPL;
    IStream_ *stm = nullptr;
    HRESULT hr = cm(&target_iid, pUnk, &stm);
    if (hr >= 0 && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppStream), stm)) {
        if (stm) tt_AtlFreeMarshalStream(stm);
        return E_POINTER;
    }
    return hr;
}

static WINAPI __attribute__((no_stack_protector)) HRESULT tt_AtlUnmarshalPtr(IStream_ *pStream, const GUID *iid, tt::IUnknown **ppUnk)
{
    if (!tt::com_clear(ppUnk)) return E_POINTER;
    GUID target_iid{};
    if (!pStream || !tt_probe_read_guid(iid, &target_iid)) return E_INVALIDARG;
    if (!tt_probe_com_iface(pStream, 3, true)) return E_INVALIDARG;
    typedef HRESULT (WINAPI *cg_t)(IStream_ *, const GUID *, void **);
    static void *slot_;
    auto cg = (cg_t)tt_cached_builtin(&slot_, "ole32", "CoGetInterfaceAndReleaseStream");
    if (!cg) return E_NOTIMPL;
    void *tmp = nullptr;
    HRESULT hr = cg(pStream, &target_iid, &tmp);
    if (hr >= 0 && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppUnk), tmp)) {
        if (tmp) tt_com_release_safe_ms(tmp);
        return E_POINTER;
    }
    return hr;
}

static WINAPI DWORD tt_AtlGetVersion(void *pReserved)
{
    (void)pReserved;
#ifdef __x86_64__
    return 0x0301u;
#else
    return 0x0300u;
#endif
}

static WINAPI void tt_AtlHiMetricToPixel(const SIZEL_ *in_hm, SIZEL_ *out_px)
{
    if (!in_hm || !out_px) return;
    SIZEL_ in_local{};
    if (!tt_peek_copy(&in_local, in_hm, sizeof(in_local)) || !tt_mem_writable(out_px, sizeof(*out_px))) return;
    int dpi_x = 96, dpi_y = 96;
    atl_get_screen_dpi(&dpi_x, &dpi_y);
    SIZEL_ out_local{};
    out_local.cx = (LONG)(((int64_t)in_local.cx * dpi_x + (in_local.cx >= 0 ? 1270 : -1270)) / 2540);
    out_local.cy = (LONG)(((int64_t)in_local.cy * dpi_y + (in_local.cy >= 0 ? 1270 : -1270)) / 2540);
    if (tt_mem_writable(out_px, sizeof(*out_px)))
        (void)tt_poke_copy(out_px, &out_local, sizeof(out_local));
}

static WINAPI void tt_AtlPixelToHiMetric(const SIZEL_ *in_px, SIZEL_ *out_hm)
{
    if (!in_px || !out_hm) return;
    SIZEL_ in_local{};
    if (!tt_peek_copy(&in_local, in_px, sizeof(in_local)) || !tt_mem_writable(out_hm, sizeof(*out_hm))) return;
    int dpi_x = 96, dpi_y = 96;
    atl_get_screen_dpi(&dpi_x, &dpi_y);
    SIZEL_ out_local{};
    out_local.cx = (LONG)(((int64_t)in_local.cx * 2540 + (in_local.cx >= 0 ? dpi_x / 2 : -dpi_x / 2)) / dpi_x);
    out_local.cy = (LONG)(((int64_t)in_local.cy * 2540 + (in_local.cy >= 0 ? dpi_y / 2 : -dpi_y / 2)) / dpi_y);
    if (tt_mem_writable(out_hm, sizeof(*out_hm)))
        (void)tt_poke_copy(out_hm, &out_local, sizeof(out_local));
}

static WINAPI HDC tt_AtlCreateTargetDC(HDC hdc, DVTARGETDEVICE_ *ptd)
{
    typedef HDC (WINAPI *cdc_t)(const WCHAR *, const WCHAR *, const WCHAR *, const void *);
    static void *slot_;
    auto cdc = (cdc_t)tt_cached_builtin(&slot_, "gdi32", "CreateDCW");
    if (!cdc) return nullptr;
    if (!ptd) {
        if (hdc) return hdc;
        static const WCHAR disp[] = { 'D','I','S','P','L','A','Y',0 };
        return cdc(disp, nullptr, nullptr, nullptr);
    }
    DVTARGETDEVICE_ hdr{};
    if (!tt_peek_copy(&hdr, ptd, offsetof(DVTARGETDEVICE_, tdData))) { tt_set_last_error(1801 /* ERROR_INVALID_PRINTER_NAME */); return nullptr; }
    if (hdr.tdSize < offsetof(DVTARGETDEVICE_, tdData)) { tt_set_last_error(1801); return nullptr; }
    if (!tt_mem_readable(ptd, hdr.tdSize)) { tt_set_last_error(1801); return nullptr; }
    tt::TryBuf td_buf;
    if (!td_buf.resize(hdr.tdSize)) { tt_set_last_error(14 /* ERROR_OUTOFMEMORY */); return nullptr; }
    if (!tt_peek_copy(td_buf.data(), ptd, hdr.tdSize)) { tt_set_last_error(1801); return nullptr; }
    const BYTE *base = reinterpret_cast<const BYTE *>(td_buf.data());
    const DWORD td_size = hdr.tdSize;
    auto checked_wstr = [&](WORD off) -> const WCHAR * {
        if (!off) return nullptr;
        if (off >= td_size || td_size - off < sizeof(WCHAR)) return nullptr;
        const WCHAR *s = (const WCHAR *)(base + off);
        size_t max_w = (td_size - off) / sizeof(WCHAR);
        for (size_t i = 0; i < max_w; i++) {
            if (s[i] == 0) return s;
        }
        return nullptr;
    };
    const WCHAR *drv = checked_wstr(hdr.tdDriverNameOffset);
    const WCHAR *dev = checked_wstr(hdr.tdDeviceNameOffset);
    const WCHAR *prt = checked_wstr(hdr.tdPortNameOffset);
    if ((hdr.tdDriverNameOffset && !drv) || (hdr.tdDeviceNameOffset && !dev) || (hdr.tdPortNameOffset && !prt)) {
        tt_set_last_error(1801);
        return nullptr;
    }
    const void *dm = nullptr;
    if (hdr.tdExtDevmodeOffset) {
        if (hdr.tdExtDevmodeOffset >= td_size || td_size - hdr.tdExtDevmodeOffset < sizeof(DEVMODEW_)) {
            tt_set_last_error(1801);
            return nullptr;
        }
        WORD dm_size = 0, dm_extra = 0;
        memcpy(&dm_size, base + hdr.tdExtDevmodeOffset + offsetof(DEVMODEW_, dmSize), sizeof(dm_size));
        memcpy(&dm_extra, base + hdr.tdExtDevmodeOffset + offsetof(DEVMODEW_, dmDriverExtra), sizeof(dm_extra));
        if ((dm_size && dm_size < offsetof(DEVMODEW_, dmFields)) ||
            (size_t)dm_size + (size_t)dm_extra > td_size - hdr.tdExtDevmodeOffset) {
            tt_set_last_error(1801);
            return nullptr;
        }
        dm = (const void *)(base + hdr.tdExtDevmodeOffset);
    }
    HDC res = cdc(drv, dev, prt, dm);
    if (!res) tt_set_last_error(1801);
    return res;
}

static WINAPI BOOL tt_AtlWaitWithMessageLoop(HANDLE hEvent)
{
    typedef DWORD (WINAPI *mwmo_t)(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
    typedef BOOL (WINAPI *pm_t)(MSG_ *, HWND, UINT, UINT, UINT);
    typedef BOOL (WINAPI *tm_t)(const MSG_ *);
    typedef LRESULT (WINAPI *dm_t)(const MSG_ *);
    static void *mw_s, *pm_s, *tm_s, *dm_s;
    auto mwmo = (mwmo_t)tt_cached_builtin(&mw_s, "user32", "MsgWaitForMultipleObjects");
    auto pm   = (pm_t)tt_cached_builtin(&pm_s, "user32", "PeekMessageW");
    auto tm   = (tm_t)tt_cached_builtin(&tm_s, "user32", "TranslateMessage");
    auto dm   = (dm_t)tt_cached_builtin(&dm_s, "user32", "DispatchMessageW");
    if (!mwmo) return FALSE;
    tt::GuestScratch<MSG_> msg;
    if (!msg) return FALSE;
    tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    for (;;) {
        DWORD r = mwmo(1, &hEvent, FALSE, INFINITE, 0x04FF /* QS_ALLINPUT */);
        if (r == WAIT_OBJECT_0) return TRUE;
        if (r == WAIT_OBJECT_0 + 1) {
            while (pm && pm(msg.get(), nullptr, 0, 0, 1 /* PM_REMOVE */)) {
                if (msg->message == 0x0012 /* WM_QUIT */) return FALSE;
                if (tm) tm(msg.get());
                if (dm) dm(msg.get());
            }
        } else {
            return FALSE;
        }
    }
}

static WINAPI HRESULT tt_AtlRegisterClassCategoriesHelper(const GUID *clsid, const ATL_CATMAP_ENTRY_ *pCatMap, BOOL bRegister)
{
    if (!pCatMap) return S_OK;
    GUID target_clsid{};
    if (!tt_probe_read_guid(clsid, &target_clsid) || !tt_mem_readable(pCatMap, sizeof(*pCatMap)))
        return E_INVALIDARG;
    typedef HRESULT (WINAPI *cci_t)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **);
    static void *slot_;
    auto cci = (cci_t)tt_cached_builtin(&slot_, "ole32", "CoCreateInstance");
    ICatRegister_ *cr = nullptr;
    HRESULT hr = cci ? cci(&CLSID_StdComponentCategoriesMgr_, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_ICatRegister_, (void **)&cr) : E_FAIL;
    if (hr < 0 || !cr) return S_OK; /* StdComponentCategoriesMgr may not be registered; non-fatal */
    tt::CallRefs refs;
    refs.hold(cr, [](void *p) { tt::com_release_safe((ICatRegister_ *)p); });
    if (!tt_probe_com_iface(cr, 9, true)) return S_OK;
    tt::StackGuid sg_clsid(target_clsid);
    if (!sg_clsid) return E_OUTOFMEMORY;
    for (const ATL_CATMAP_ENTRY_ *e = pCatMap;; e++) {
        ATL_CATMAP_ENTRY_ ent{};
        if (!tt_peek_copy(&ent, e, sizeof(ent)) || ent.iType == 0) break;
        GUID catid{};
        if (!tt_probe_read_guid(ent.pcatid, &catid)) continue;
        tt::StackGuid sg_cat(catid);
        if (!sg_cat) return E_OUTOFMEMORY;
        if (ent.iType == 1 /* _ATL_CATMAP_ENTRY_IMPLEMENTED */) {
            tt::AppCall app;
            if (bRegister) cr->RegisterClassImplCategories(sg_clsid, 1, sg_cat.ptr());
            else cr->UnRegisterClassImplCategories(sg_clsid, 1, sg_cat.ptr());
        } else if (ent.iType == 2 /* _ATL_CATMAP_ENTRY_REQUIRED */) {
            tt::AppCall app;
            if (bRegister) cr->RegisterClassReqCategories(sg_clsid, 1, sg_cat.ptr());
            else cr->UnRegisterClassReqCategories(sg_clsid, 1, sg_cat.ptr());
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_AtlGetObjectSourceInterface(tt::IUnknown *punkObj, GUID *plibid, GUID *piid, USHORT *pdwMajor, USHORT *pdwMinor)
{
    if (!punkObj || !plibid || !piid || !pdwMajor || !pdwMinor) return E_POINTER;
    if (!tt_mem_writable(plibid, sizeof(*plibid)) || !tt_mem_writable(piid, sizeof(*piid)) ||
        !tt_mem_writable(pdwMajor, sizeof(*pdwMajor)) || !tt_mem_writable(pdwMinor, sizeof(*pdwMinor)))
        return E_POINTER;
    if (!tt_poke_zero(plibid, sizeof(*plibid)) || !tt_poke_zero(piid, sizeof(*piid)) ||
        !tt_poke_zero(pdwMajor, sizeof(*pdwMajor)) || !tt_poke_zero(pdwMinor, sizeof(*pdwMinor)))
        return E_POINTER;
    if (!tt_probe_com_iface(punkObj, 3, true)) return E_INVALIDARG;
    IProvideClassInfo2_ *pci2 = nullptr;
    HRESULT hr = atl_qi(punkObj, IID_IProvideClassInfo2_, (void **)&pci2);
    if (hr == S_OK && pci2) {
        tt::CallRefs refs;
        refs.hold(pci2, [](void *p) { tt::com_release_safe((IProvideClassInfo2_ *)p); });
        if (!tt_probe_com_iface(pci2, 5, true)) return E_NOINTERFACE;
        tt::GuestScratch<GUID> src_sc;
        if (!src_sc) return E_OUTOFMEMORY;
        *src_sc.get() = {};
        { tt::AppCall app; hr = pci2->GetGUID(1 /* GUIDKIND_DEFAULT_SOURCE_DISP_IID */, src_sc.get()); }
        if (hr == S_OK && !tt_poke_copy(piid, src_sc.get(), sizeof(GUID))) return E_POINTER;
        ITypeInfo_ *ti = nullptr;
        HRESULT chr = E_FAIL;
        if (hr == S_OK) { tt::AppCall app; chr = pci2->GetClassInfo((void **)&ti); }
        if (hr == S_OK && chr == S_OK && ti) {
            refs.hold(ti, [](void *p) { tt::com_release_safe((ITypeInfo_ *)p); });
            if (tt_probe_com_iface(ti, 19, true)) {
                ITypeLib_ *tl = nullptr;
                UINT idx = 0;
                HRESULT thr;
                { tt::AppCall app; thr = ti->GetContainingTypeLib((void **)&tl, &idx); }
                if (thr == S_OK && tl) {
                    refs.hold(tl, [](void *p) { tt::com_release_safe((ITypeLib_ *)p); });
                    if (tt_probe_com_iface(tl, 13, true)) {
                        struct TLIBATTR_ { GUID guid; DWORD lcid; int syskind; WORD wMajorVerNum; WORD wMinorVerNum; WORD wLibFlags; };
                        TLIBATTR_ *attr = nullptr;
                        HRESULT lhr;
                        { tt::AppCall app; lhr = tl->GetLibAttr((void **)&attr); }
                        if (lhr == S_OK && attr) {
                            TLIBATTR_ snap{};
                            bool ok_attr = tt_peek_copy(&snap, attr, sizeof(snap));
                            { tt::AppCall app; tl->ReleaseTLibAttr(attr); }
                            if (ok_attr) {
                                USHORT maj = snap.wMajorVerNum, min = snap.wMinorVerNum;
                                if (!tt_poke_copy(plibid, &snap.guid, sizeof(snap.guid)) ||
                                    !tt_poke_copy(pdwMajor, &maj, sizeof(maj)) ||
                                    !tt_poke_copy(pdwMinor, &min, sizeof(min)))
                                    return E_POINTER;
                            }
                        }
                    }
                }
            }
        }
        return hr;
    }
    return E_NOINTERFACE;
}

/* ------------------------------------------------------------------ ATL Persistence Helpers */

static WINAPI HRESULT tt_AtlIPersistStreamInit_Load(IStream_ *pStm, ATL_PROPMAP_ENTRY_ *pMap, void *pThis, tt::IUnknown *pUnk)
{
    (void)pUnk;
    if (!tt_probe_com_iface(pStm, 4, true) || !pMap || !pThis) return E_INVALIDARG;
    DWORD ver = 0;
    HRESULT hr = tt_istream_read_exact(pStm, &ver, sizeof(ver), nullptr, S_OK, false, true);
    if (hr < 0) return hr;
    for (ATL_PROPMAP_ENTRY_ *e = pMap;; e++) {
        ATL_PROPMAP_ENTRY_ ent{};
        if (!tt_peek_copy(&ent, e, sizeof(ent))) return E_INVALIDARG;
        if (!ent.pclsidPropPage) break;
        if (!ent.szDesc) continue;
        size_t dlen = 0;
        if (!tt_peek_len(ent.szDesc, &dlen)) return E_INVALIDARG;
        if (ent.dwSizeData && ent.vt != VT_BSTR && ent.vt != VT_UNKNOWN && ent.vt != VT_DISPATCH) {
            if ((uintptr_t)pThis > UINTPTR_MAX - ent.dwOffsetData) return E_INVALIDARG;
            BYTE *dst = (BYTE *)pThis + ent.dwOffsetData;
            if (!tt_mem_writable(dst, ent.dwSizeData)) return E_INVALIDARG;
            hr = tt_istream_read_exact(pStm, dst, ent.dwSizeData, nullptr, S_OK, true, true);
            if (hr < 0) return hr;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_AtlIPersistStreamInit_Save(IStream_ *pStm, BOOL fClearDirty, ATL_PROPMAP_ENTRY_ *pMap, void *pThis, tt::IUnknown *pUnk)
{
    (void)fClearDirty; (void)pUnk;
    if (!tt_probe_com_iface(pStm, 5, true) || !pMap || !pThis) return E_INVALIDARG;
    DWORD ver = 0x0300u;
    HRESULT hr = tt_istream_write_exact(pStm, &ver, sizeof(ver), nullptr, E_FAIL, false, true);
    if (hr < 0) return hr;
    for (ATL_PROPMAP_ENTRY_ *e = pMap;; e++) {
        ATL_PROPMAP_ENTRY_ ent{};
        if (!tt_peek_copy(&ent, e, sizeof(ent))) return E_INVALIDARG;
        if (!ent.pclsidPropPage) break;
        if (!ent.szDesc) continue;
        size_t dlen = 0;
        if (!tt_peek_len(ent.szDesc, &dlen)) return E_INVALIDARG;
        if (ent.dwSizeData && ent.vt != VT_BSTR && ent.vt != VT_UNKNOWN && ent.vt != VT_DISPATCH) {
            if ((uintptr_t)pThis > UINTPTR_MAX - ent.dwOffsetData) return E_INVALIDARG;
            BYTE *src = (BYTE *)pThis + ent.dwOffsetData;
            if (!tt_mem_readable(src, ent.dwSizeData)) return E_INVALIDARG;
            hr = tt_istream_write_exact(pStm, src, ent.dwSizeData, nullptr, E_FAIL, true, true);
            if (hr < 0) return hr;
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_AtlIPersistPropertyBag_Load(IPropertyBag_ *pPropBag, void *pErrorLog, ATL_PROPMAP_ENTRY_ *pMap, void *pThis, tt::IUnknown *pUnk)
{
    (void)pUnk;
    if (!tt_probe_com_iface(pPropBag, 4, true) || !pMap || !pThis) return E_INVALIDARG;
    tt::GuestScratch<PROPVARIANT> var;
    if (!var) return E_OUTOFMEMORY;
    tt::UnwindUndo var_undo(var.heap ? (void *)var.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    /* direct tt_VariantClear */
    for (ATL_PROPMAP_ENTRY_ *e = pMap;; e++) {
        ATL_PROPMAP_ENTRY_ ent{};
        if (!tt_peek_copy(&ent, e, sizeof(ent))) return E_INVALIDARG;
        if (!ent.pclsidPropPage) break;
        if (!ent.szDesc) continue;
        size_t dlen = 0;
        if (!tt_peek_len(ent.szDesc, &dlen)) return E_INVALIDARG;
        memset(var.get(), 0, sizeof(PROPVARIANT));
        var->vt = ent.vt;
        HRESULT hr;
        { tt::AppCall app; hr = pPropBag->Read(ent.szDesc, var.get(), pErrorLog); }
        bool transferred = false;
        bool poke_failed = false;
        if (hr == S_OK && ent.dwSizeData && ent.dwSizeData <= 8) {
            if ((uintptr_t)pThis > UINTPTR_MAX - ent.dwOffsetData) {
                poke_failed = true;
            } else {
                BYTE *dst = (BYTE *)pThis + ent.dwOffsetData;
                bool is_ptr_vt = (var->vt == VT_BSTR || var->vt == VT_UNKNOWN || var->vt == VT_DISPATCH);
                if (!is_ptr_vt) {
                    if (tt_poke_copy(dst, &var->uhVal, ent.dwSizeData)) transferred = true;
                    else poke_failed = true;
                } else if (var->vt == ent.vt && ent.dwSizeData == sizeof(void *)) {
                    if (tt_poke_copy(dst, &var->uhVal, sizeof(void *))) {
                        var->vt = VT_EMPTY;
                        transferred = true;
                    } else {
                        poke_failed = true;
                    }
                }
            }
        }
        if (!transferred && var->vt != VT_EMPTY) {
            tt_VariantClear((VARIANT *)var.get());
        }
        if (poke_failed) return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_AtlIPersistPropertyBag_Save(IPropertyBag_ *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties, ATL_PROPMAP_ENTRY_ *pMap, void *pThis, tt::IUnknown *pUnk)
{
    (void)fClearDirty; (void)fSaveAllProperties; (void)pUnk;
    if (!tt_probe_com_iface(pPropBag, 5, true) || !pMap || !pThis) return E_INVALIDARG;
    tt::GuestScratch<PROPVARIANT> var;
    if (!var) return E_OUTOFMEMORY;
    tt::UnwindUndo var_undo(var.heap ? (void *)var.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    for (ATL_PROPMAP_ENTRY_ *e = pMap;; e++) {
        ATL_PROPMAP_ENTRY_ ent{};
        if (!tt_peek_copy(&ent, e, sizeof(ent))) return E_INVALIDARG;
        if (!ent.pclsidPropPage) break;
        if (!ent.szDesc) continue;
        size_t dlen = 0;
        if (!tt_peek_len(ent.szDesc, &dlen)) return E_INVALIDARG;
        if (ent.dwSizeData && ent.dwSizeData <= 8) {
            if ((uintptr_t)pThis > UINTPTR_MAX - ent.dwOffsetData) return E_INVALIDARG;
            memset(var.get(), 0, sizeof(PROPVARIANT));
            var->vt = ent.vt;
            if (!tt_peek_copy(&var->uhVal, (BYTE *)pThis + ent.dwOffsetData, ent.dwSizeData))
                return E_INVALIDARG;
            HRESULT hr;
            { tt::AppCall app; hr = pPropBag->Write(ent.szDesc, var.get()); }
            if (hr < 0) return hr;
        }
    }
    return S_OK;
}

/* ------------------------------------------------------------------ ATL 3.0 Module Helpers */

namespace {
void atl_cs_init(ATL_CS *cs)
{
    typedef void (WINAPI *fn_t)(ATL_CS *);
    static void *s;
    auto fn = (fn_t)tt_cached_builtin(&s, "kernel32", "InitializeCriticalSection");
    if (fn) fn(cs);
}
void atl_cs_enter(ATL_CS *cs)
{
    typedef void (WINAPI *fn_t)(ATL_CS *);
    static void *s;
    auto fn = (fn_t)tt_cached_builtin(&s, "kernel32", "EnterCriticalSection");
    if (fn) fn(cs);
}
void atl_cs_leave(ATL_CS *cs)
{
    typedef void (WINAPI *fn_t)(ATL_CS *);
    static void *s;
    auto fn = (fn_t)tt_cached_builtin(&s, "kernel32", "LeaveCriticalSection");
    if (fn) fn(cs);
}
void atl_cs_del(ATL_CS *cs)
{
    typedef void (WINAPI *fn_t)(ATL_CS *);
    static void *s;
    auto fn = (fn_t)tt_cached_builtin(&s, "kernel32", "DeleteCriticalSection");
    if (fn) fn(cs);
}
}

static WINAPI __attribute__((no_stack_protector)) HRESULT tt_AtlModuleInit(ATL_MODULEW_ *pM, ATL_OBJMAP_ENTRYW_ *p, HINSTANCE h)
{
    UINT cb = 0;
    if (!pM || !tt_peek_u32(&pM->cbSize, &cb)) return E_INVALIDARG;
    constexpr UINT sz_v21 = (UINT)offsetof(ATL_MODULEW_, dwAtlBuildVer);
    constexpr UINT sz_v30 = (UINT)sizeof(ATL_MODULEW_);
#if TT_64
    constexpr UINT sz_v30_pad = (UINT)(sizeof(ATL_MODULEW_) + sizeof(void *));
    if (cb != sz_v21 && cb != sz_v30 && cb != sz_v30_pad)
        return E_INVALIDARG;
#else
    if (cb != sz_v21 && cb != sz_v30)
        return E_INVALIDARG;
#endif
    if (!tt_mem_writable(pM, cb)) return E_INVALIDARG;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(&pM->m_hInst), h) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(&pM->m_hInstResource), h) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(&pM->m_hInstTypeLib), h) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(&pM->m_pObjMap), p) ||
        !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pM->m_nLockCnt), 0u) ||
        !tt::com_poke_ptr_ms(reinterpret_cast<void **>(&pM->m_hHeap), nullptr))
        return E_INVALIDARG;
    atl_cs_init(&pM->m_csStaticDataInit);
    atl_cs_init(&pM->m_csWindowCreate);
    atl_cs_init(&pM->m_csObjMap);
    if (cb >= sizeof(ATL_MODULEW_)) {
        if (!tt::com_poke_u32_ms(&pM->dwAtlBuildVer, 0x0300u) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(&pM->m_pCreateWndList), nullptr) ||
            !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&pM->m_bDestroyHeap), (uint32_t)FALSE) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(&pM->m_pTermFuncs), nullptr))
            return E_INVALIDARG;
    }
    if (p) {
        for (ATL_OBJMAP_ENTRYW_ *e = p;; e++) {
            ATL_OBJMAP_ENTRYW_ ent{};
            if (!tt_peek_copy(&ent, e, sizeof(ent)) || !ent.pclsid) break;
            if (ent.pfnObjectMain && tt_code_callable((const void *)ent.pfnObjectMain)) { tt::AppCall app; ent.pfnObjectMain(TRUE); }
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_AtlModuleTerm(ATL_MODULEW_ *pM)
{
    UINT cb = 0;
    if (!pM || !tt_mem_writable(pM, offsetof(ATL_MODULEW_, dwAtlBuildVer)) || !tt_peek_u32(&pM->cbSize, &cb)) return E_INVALIDARG;
    if (cb >= sizeof(ATL_MODULEW_) && !tt_mem_writable(pM, sizeof(ATL_MODULEW_))) return E_INVALIDARG;
    void *obj_map_raw = nullptr;
    if (!tt_peek_ptr(&pM->m_pObjMap, &obj_map_raw)) return E_INVALIDARG;
    auto *obj_map = static_cast<ATL_OBJMAP_ENTRYW_ *>(obj_map_raw);
    if (obj_map) {
        for (ATL_OBJMAP_ENTRYW_ *e = obj_map;; e++) {
            ATL_OBJMAP_ENTRYW_ ent{};
            if (!tt_peek_copy(&ent, e, sizeof(ent)) || !ent.pclsid) break;
            if (ent.pCF) {
                tt::IUnknown *null_unk = nullptr;
                (void)tt_poke_copy(&e->pCF, &null_unk, sizeof(null_unk));
                tt::com_release_safe(ent.pCF);
            }
            if (ent.pfnObjectMain && tt_code_callable((const void *)ent.pfnObjectMain)) {
                tt::AppCall app;
                ent.pfnObjectMain(FALSE);
            }
        }
    }
    if (cb >= sizeof(ATL_MODULEW_)) {
        ATL_TERMFUNC_ELEM_ *cur = nullptr;
        ATL_TERMFUNC_ELEM_ *null_tf = nullptr;
        if (tt_peek_copy(&cur, &pM->m_pTermFuncs, sizeof(cur)))
            (void)tt_poke_copy(&pM->m_pTermFuncs, &null_tf, sizeof(null_tf));
        auto free_term_chain = [](void *x) {
            ATL_TERMFUNC_ELEM_ *node = (ATL_TERMFUNC_ELEM_ *)x;
            while (node) {
                ATL_TERMFUNC_ELEM_ elem{};
                if (!tt_peek_copy(&elem, node, sizeof(elem))) break;
                tt_heap_free(node);
                node = elem.pNext;
            }
        };
        while (cur) {
            ATL_TERMFUNC_ELEM_ elem{};
            if (!tt_peek_copy(&elem, cur, sizeof(elem))) break;
            tt_heap_free(cur);
            tt::UnwindUndo chain_u(elem.pNext, free_term_chain);
            if (elem.pFunc && tt_code_callable((const void *)elem.pFunc)) {
                tt::AppCall app;
                elem.pFunc(elem.dw);
            }
            chain_u.end();
            cur = elem.pNext;
        }
    }
    if (tt_mem_writable(pM, offsetof(ATL_MODULEW_, dwAtlBuildVer))) {
        atl_cs_del(&pM->m_csStaticDataInit);
        atl_cs_del(&pM->m_csWindowCreate);
        atl_cs_del(&pM->m_csObjMap);
    }
    return S_OK;
}

static WINAPI HRESULT tt_AtlModuleAddTermFunc(ATL_MODULEW_ *pM, ATL_TERMFUNC_ pFunc, DWORD_PTR dw)
{
    UINT cb = 0;
    if (!pM || !pFunc || !tt_peek_copy(&cb, &pM->cbSize, sizeof cb)) return E_INVALIDARG;
    if (cb < sizeof(ATL_MODULEW_)) return S_OK;
    if (!tt_mem_writable(pM, sizeof(ATL_MODULEW_))) return E_INVALIDARG;
    auto *elem = (ATL_TERMFUNC_ELEM_ *)tt_heap_alloc(sizeof(ATL_TERMFUNC_ELEM_), false);
    if (!elem) return E_OUTOFMEMORY;
    elem->pFunc = pFunc;
    elem->dw = dw;
    elem->pNext = nullptr;
    tt::UnwindUndo elem_u(elem, tt_heap_free);
    tt::UnwindUndo cs_undo(nullptr, [](void *p) { if (p) atl_cs_leave((ATL_CS *)p); }, false);
    atl_cs_enter(&pM->m_csStaticDataInit);
    cs_undo.held(&pM->m_csStaticDataInit);
    ATL_TERMFUNC_ELEM_ *head = nullptr;
    bool ok = tt_peek_copy(&head, &pM->m_pTermFuncs, sizeof head);
    if (ok) {
        elem->pNext = head;
        ok = tt_poke_copy(&pM->m_pTermFuncs, &elem, sizeof elem);
        if (ok) elem_u.end();
    }
    cs_undo.end();
    atl_cs_leave(&pM->m_csStaticDataInit);
    if (!ok) {
        elem_u.end();
        tt_heap_free(elem);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI void tt_AtlModuleAddCreateWndData(ATL_MODULEW_ *pM, ATL_CREATE_WND_DATA_ *pData, void *pvObject)
{
    UINT cb = 0;
    if (!pM || !pData || !tt_peek_copy(&cb, &pM->cbSize, sizeof cb)) return;
    if (cb < offsetof(ATL_MODULEW_, m_bDestroyHeap)) return;
    if (!tt_mem_writable(pM, offsetof(ATL_MODULEW_, m_bDestroyHeap)) || !tt_mem_writable(pData, sizeof(*pData))) return;
    typedef DWORD (WINAPI *gtid_t)(void);
    static void *s;
    auto gtid = (gtid_t)tt_cached_builtin(&s, "kernel32", "GetCurrentThreadId");
    DWORD tid = gtid ? gtid() : 0;
    tt::UnwindUndo cs_undo(nullptr, [](void *p) { if (p) atl_cs_leave((ATL_CS *)p); }, false);
    atl_cs_enter(&pM->m_csWindowCreate);
    cs_undo.held(&pM->m_csWindowCreate);
    ATL_CREATE_WND_DATA_ *head = nullptr;
    if (tt_peek_copy(&head, &pM->m_pCreateWndList, sizeof head)) {
        ATL_CREATE_WND_DATA_ node{ pvObject, tid, head };
        if (tt_mem_writable(pData, sizeof(*pData)) && tt_poke_copy(pData, &node, sizeof node))
            (void)tt_poke_copy(&pM->m_pCreateWndList, &pData, sizeof pData);
    }
    cs_undo.end();
    atl_cs_leave(&pM->m_csWindowCreate);
}

static WINAPI void *tt_AtlModuleExtractCreateWndData(ATL_MODULEW_ *pM)
{
    UINT cb = 0;
    if (!pM || !tt_peek_copy(&cb, &pM->cbSize, sizeof cb)) return nullptr;
    if (cb < offsetof(ATL_MODULEW_, m_bDestroyHeap)) return nullptr;
    if (!tt_mem_writable(pM, offsetof(ATL_MODULEW_, m_bDestroyHeap))) return nullptr;
    typedef DWORD (WINAPI *gtid_t)(void);
    static void *s;
    auto gtid = (gtid_t)tt_cached_builtin(&s, "kernel32", "GetCurrentThreadId");
    DWORD tid = gtid ? gtid() : 0;
    void *res = nullptr;
    tt::UnwindUndo cs_undo(nullptr, [](void *p) { if (p) atl_cs_leave((ATL_CS *)p); }, false);
    atl_cs_enter(&pM->m_csWindowCreate);
    cs_undo.held(&pM->m_csWindowCreate);
    ATL_CREATE_WND_DATA_ **pp = &pM->m_pCreateWndList;
    ATL_CREATE_WND_DATA_ *cur = nullptr;
    while (tt_peek_copy(&cur, pp, sizeof cur) && cur) {
        ATL_CREATE_WND_DATA_ node{};
        if (!tt_peek_copy(&node, cur, sizeof node)) break;
        if (node.m_dwThreadID == tid) {
            if (tt_mem_writable(pp, sizeof(*pp)) && tt_poke_copy(pp, &node.m_pNext, sizeof node.m_pNext))
                res = node.m_pThis;
            break;
        }
        pp = &cur->m_pNext;
    }
    cs_undo.end();
    atl_cs_leave(&pM->m_csWindowCreate);
    return res;
}

static WINAPI HRESULT tt_AtlModuleGetClassObject(ATL_MODULEW_ *pM, const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!pM || !tt_mem_writable(pM, offsetof(ATL_MODULEW_, dwAtlBuildVer))) return E_INVALIDARG;
    void *null_v = nullptr;
    if (!ppv || !tt_poke_copy(ppv, &null_v, sizeof(null_v))) return E_POINTER;
    GUID want_clsid{}, want_iid{};
    if (!rclsid || !riid || !tt_peek_copy(&want_clsid, rclsid, sizeof(GUID)) || !tt_peek_copy(&want_iid, riid, sizeof(GUID)))
        return E_INVALIDARG;
    ATL_OBJMAP_ENTRYW_ *obj_map = nullptr;
    if (!tt_peek_copy(&obj_map, &pM->m_pObjMap, sizeof(obj_map)) || !obj_map) return CLASS_E_CLASSNOTAVAILABLE_;
    for (ATL_OBJMAP_ENTRYW_ *e = obj_map;; e++) {
        ATL_OBJMAP_ENTRYW_ esnap{};
        if (!tt_peek_copy(&esnap, e, sizeof(esnap)) || !esnap.pclsid) break;
        GUID entry_clsid{};
        if (!tt_peek_copy(&entry_clsid, esnap.pclsid, sizeof(GUID))) return E_INVALIDARG;
        if (entry_clsid == want_clsid && esnap.pfnGetClassObject) {
            ATL_CREATORFUNC_ get_co = esnap.pfnGetClassObject;
            void *create_inst = (void *)esnap.pfnCreateInstance;
            if (!tt_code_callable((const void *)get_co) || !tt_mem_writable(&e->pCF, sizeof(e->pCF)))
                return E_INVALIDARG;
            tt::CallRefs refs;
            HRESULT hr = S_OK;
            tt::IUnknown *cf = nullptr;
            {
                tt::UnwindUndo cs_undo(nullptr, [](void *p) { if (p) atl_cs_leave((ATL_CS *)p); }, false);
                atl_cs_enter(&pM->m_csObjMap);
                cs_undo.held(&pM->m_csObjMap);
                tt::IUnknown *cur_cf = nullptr;
                (void)tt_peek_copy(&cur_cf, &e->pCF, sizeof(cur_cf));
                if (!cur_cf) {
                    tt::StackGuid sg_unk(IID_IUnknown);
                    if (!sg_unk) {
                        hr = E_OUTOFMEMORY;
                    } else {
                        tt::AppCall app;
                        hr = get_co(create_inst, sg_unk.ptr(), (void **)&e->pCF);
                    }
                }
                if (!tt_peek_copy(&cf, &e->pCF, sizeof(cf))) cf = nullptr;
                if (cf && tt::com_addref_safe(cf)) {
                    refs.hold(cf, [](void *p) { tt::com_release_safe((tt::IUnknown *)p); });
                } else {
                    cf = nullptr;
                }
                cs_undo.end();
                atl_cs_leave(&pM->m_csObjMap);
            }
            if (hr < 0) return hr;
            if (!cf || !tt_probe_com_iface(cf, 3, true)) return CLASS_E_CLASSNOTAVAILABLE_;
            { tt::AppCall app; hr = cf->QueryInterface(want_iid, ppv); }
            return hr;
        }
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI HRESULT tt_AtlModuleRegisterClassObjects(ATL_MODULEW_ *pM, DWORD dwClsContext, DWORD dwFlags)
{
    if (!pM || !tt_mem_readable(pM, offsetof(ATL_MODULEW_, dwAtlBuildVer))) return E_INVALIDARG;
    ATL_OBJMAP_ENTRYW_ *obj_map = nullptr;
    if (!tt_peek_copy(&obj_map, &pM->m_pObjMap, sizeof(obj_map)) || !obj_map) return S_OK;
    typedef HRESULT (WINAPI *crco_t)(const GUID *, tt::IUnknown *, DWORD, DWORD, DWORD *);
    typedef HRESULT (WINAPI *cr_t)(DWORD);
    static void *s, *sr;
    auto crco = (crco_t)tt_cached_builtin(&s, "ole32", "CoRegisterClassObject");
    auto cr = (cr_t)tt_cached_builtin(&sr, "ole32", "CoRevokeClassObject");
    for (ATL_OBJMAP_ENTRYW_ *e = obj_map;; e++) {
        ATL_OBJMAP_ENTRYW_ esnap{};
        if (!tt_peek_copy(&esnap, e, sizeof(esnap)) || !esnap.pclsid) break;
        GUID clsid{};
        if (!tt_peek_copy(&clsid, esnap.pclsid, sizeof(GUID))) return E_INVALIDARG;
        ATL_CREATORFUNC_ get_co = esnap.pfnGetClassObject;
        if (!get_co) continue;
        if (!tt_code_callable((const void *)get_co) || !tt_mem_writable(&e->dwRegister, sizeof(e->dwRegister)))
            return E_INVALIDARG;
        tt::CallRefs refs;
        tt::IUnknown *unk = nullptr;
        tt::StackGuid sg_unk(IID_IUnknown);
        if (!sg_unk) return E_OUTOFMEMORY;
        HRESULT hr;
        { tt::AppCall app; hr = get_co((void *)esnap.pfnCreateInstance, sg_unk.ptr(), (void **)&unk); }
        if (unk) refs.hold(unk, [](void *p) { tt::com_release_safe((tt::IUnknown *)p); });
        if (hr < 0) return hr;
        if (crco) {
            DWORD reg = 0;
            hr = crco(&clsid, unk, dwClsContext, dwFlags, &reg);
            if (hr < 0) return hr;
            if (!tt_poke_copy(&e->dwRegister, &reg, sizeof(reg))) {
                if (reg && cr) cr(reg);
                return E_INVALIDARG;
            }
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_AtlModuleRevokeClassObjects(ATL_MODULEW_ *pM)
{
    if (!pM || !tt_mem_readable(pM, offsetof(ATL_MODULEW_, m_pObjMap) + sizeof(pM->m_pObjMap)))
        return E_INVALIDARG;
    ATL_OBJMAP_ENTRYW_ *obj_map = nullptr;
    if (!tt_peek_copy(&obj_map, &pM->m_pObjMap, sizeof(obj_map)) || !obj_map) return S_OK;
    typedef HRESULT (WINAPI *cr_t)(DWORD);
    static void *s;
    auto cr = (cr_t)tt_cached_builtin(&s, "ole32", "CoRevokeClassObject");
    for (ATL_OBJMAP_ENTRYW_ *e = obj_map;; e++) {
        ATL_OBJMAP_ENTRYW_ esnap{};
        if (!tt_peek_copy(&esnap, e, sizeof(esnap))) return E_INVALIDARG;
        if (!esnap.pclsid) break;
        DWORD reg = esnap.dwRegister;
        if (reg && cr) {
            cr(reg);
            DWORD zero = 0;
            (void)tt_poke_copy(&e->dwRegister, &zero, sizeof zero);
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_AtlModuleLoadTypeLib(ATL_MODULEW_ *pM, const WCHAR *lpszIndex, WCHAR **pbstrPath, ITypeLib_ **ppTypeLib)
{
    HINSTANCE hInstTL = nullptr;
    if (!pM || !pbstrPath || !ppTypeLib ||
        !tt_peek_copy(&hInstTL, &pM->m_hInstTypeLib, sizeof hInstTL) ||
        !tt_mem_writable(pbstrPath, sizeof(*pbstrPath)) ||
        !tt_mem_writable(ppTypeLib, sizeof(*ppTypeLib)))
        return E_POINTER;
    WCHAR *null_bstr = nullptr;
    if (!tt::com_clear(pbstrPath) || !tt::com_clear(ppTypeLib))
        return E_POINTER;
    std::u16string idx_s;
    if (lpszIndex && !tt_peek_guest_wstr(lpszIndex, idx_s))
        return E_INVALIDARG;
    typedef DWORD (WINAPI *gmf_t)(HMODULE, WCHAR *, DWORD);
    typedef HRESULT (WINAPI *ltl_t)(const WCHAR *, ITypeLib_ **);
    static void *gmf_s, *ltl_s;
    auto gmf = (gmf_t)tt_cached_builtin(&gmf_s, "kernel32", "GetModuleFileNameW");
    auto ltl = (ltl_t)tt_cached_builtin(&ltl_s, "oleaut32", "LoadTypeLib");
    if (!gmf) { tt_set_last_error(0); return TYPE_E_CANTLOADLIBRARY_; }
    std::u16string full;
    DWORD cap = MAX_PATH;
    for (;;) {
        if (!tt::try_str_reset_resize(full, cap)) return E_OUTOFMEMORY;
        DWORD n = gmf(hInstTL, reinterpret_cast<WCHAR *>(full.data()), cap);
        if (!n) { tt_set_last_error(0); return TYPE_E_CANTLOADLIBRARY_; }
        if (n < cap) { full.resize(n); break; }
        if (cap > UINT32_MAX / 2u) return E_OUTOFMEMORY;
        cap *= 2u;
    }
    if (!idx_s.empty()) {
        size_t need = 0;
        if (!tt::checked_add(full.size(), idx_s.size(), &need) || !tt::try_str_reserve(full, need))
            return E_OUTOFMEMORY;
        full += idx_s;
    }
    ITypeLib_ *tl = nullptr;
    HRESULT hr = ltl ? ltl((const WCHAR *)full.c_str(), &tl) : TYPE_E_CANTLOADLIBRARY_;
    if (hr == S_OK) {
        tt::UnwindUndo tl_u(tl, [](void *p) { if (p) tt::com_release_safe((ITypeLib_ *)p); });
        WCHAR *bstr = tt_SysAllocString((const WCHAR *)full.c_str());
        if (!bstr) {
            tl_u.end();
            if (tl) tt::com_release_safe(tl);
            return E_OUTOFMEMORY;
        }
        if (!tt_mem_writable(pbstrPath, sizeof(*pbstrPath)) ||
            !tt_mem_writable(ppTypeLib, sizeof(*ppTypeLib)) ||
            !tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrPath), bstr)) {
            tt_SysFreeString(bstr);
            tl_u.end();
            if (tl) tt::com_release_safe(tl);
            return E_POINTER;
        }
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppTypeLib), tl)) {
            (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(pbstrPath), null_bstr);
            tt_SysFreeString(bstr);
            tl_u.end();
            if (tl) tt::com_release_safe(tl);
            return E_POINTER;
        }
        tl_u.end();
    } else if (hr == TYPE_E_CANTLOADLIBRARY_) tt_set_last_error(0);
    return hr;
}

static WINAPI HRESULT tt_AtlModuleRegisterTypeLib(ATL_MODULEW_ *pM, const WCHAR *lpszIndex)
{
    if (!pM) return E_INVALIDARG;
    WCHAR *bstr = nullptr;
    ITypeLib_ *tl = nullptr;
    HRESULT hr = tt_AtlModuleLoadTypeLib(pM, lpszIndex, &bstr, &tl);
    if (hr < 0) return hr;
    tt::CallRefs refs;
    if (bstr) refs.hold(bstr, [](void *p) { tt_SysFreeString((WCHAR *)p); });
    if (tl) refs.hold(tl, [](void *p) { tt::com_release_safe((ITypeLib_ *)p); });
    typedef HRESULT (WINAPI *rtl_t)(ITypeLib_ *, const WCHAR *, const WCHAR *);
    static void *rtl_s;
    auto rtl = (rtl_t)tt_cached_builtin(&rtl_s, "oleaut32", "RegisterTypeLib");
    if (rtl) hr = rtl(tl, bstr, nullptr);
    return hr;
}

static WINAPI HRESULT tt_AtlModuleUnRegisterTypeLib(ATL_MODULEW_ *pM, const WCHAR *lpszIndex)
{
    if (!pM || !tt_mem_readable(pM, offsetof(ATL_MODULEW_, m_hInstTypeLib) + sizeof(HINSTANCE)))
        return E_INVALIDARG;
    WCHAR *bstr = nullptr;
    ITypeLib_ *tl = nullptr;
    HRESULT hr = tt_AtlModuleLoadTypeLib(pM, lpszIndex, &bstr, &tl);
    if (hr < 0) return hr;
    tt::CallRefs refs;
    if (bstr) refs.hold(bstr, [](void *p) { tt_SysFreeString((WCHAR *)p); });
    if (tl) refs.hold(tl, [](void *p) { tt::com_release_safe((ITypeLib_ *)p); });
    typedef HRESULT (WINAPI *urtl_t)(const GUID *, WORD, WORD, DWORD, int);
    static void *urtl_s;
    auto urtl = (urtl_t)tt_cached_builtin(&urtl_s, "oleaut32", "UnRegisterTypeLib");
    if (tl) {
        if (!tt_probe_com_iface(tl, 13, true)) return E_FAIL;
        void *raw_attr = nullptr;
        { tt::AppCall app; hr = tl->GetLibAttr(&raw_attr); }
        if (hr >= 0 && raw_attr) {
            TLIBATTR_ snap{};
            bool ok_attr = tt_peek_copy(&snap, raw_attr, sizeof(snap));
            { tt::AppCall app; tl->ReleaseTLibAttr(raw_attr); }
            if (!ok_attr) return E_POINTER;
            hr = urtl ? urtl(&snap.guid, snap.wMajorVerNum, snap.wMinorVerNum, snap.lcid, snap.syskind) : E_FAIL;
        }
    }
    return hr;
}

static WINAPI DEVMODEA_ *tt_AtlDevModeW2A(DEVMODEA_ *lpDevModeA, const DEVMODEW_ *lpDevModeW)
{
    if (!lpDevModeA || !lpDevModeW) return nullptr;
    const size_t min_w = offsetof(DEVMODEW_, dmFields);
    DEVMODEW_ src_w{};
    if (!tt_peek_copy(&src_w, lpDevModeW, min_w)) return nullptr;
    const WORD size_w = src_w.dmSize;
    const WORD extra = src_w.dmDriverExtra;
    if (size_w < min_w) return nullptr;
    const size_t avail_w = std::min<size_t>(size_w, sizeof(DEVMODEW_));
    if (avail_w > min_w && !tt_peek_copy((BYTE *)&src_w + min_w, (const BYTE *)lpDevModeW + min_w, avail_w - min_w))
        return nullptr;
    size_t src_end = 0;
    if (!tt::checked_add((size_t)size_w, (size_t)extra, &src_end)) return nullptr;
    tt::TryBuf extra_buf;
    if (extra) {
        if (!extra_buf.resize(extra) || !tt_peek_copy(extra_buf.data(), (const BYTE *)lpDevModeW + size_w, extra))
            return nullptr;
    }
    const size_t form_end_w = offsetof(DEVMODEW_, dmFormName) + sizeof(src_w.dmFormName);
    const size_t size_a = avail_w >= form_end_w ? avail_w - 64 : avail_w - 32;
    size_t dst_total = 0;
    if (!tt::checked_add(size_a, (size_t)extra, &dst_total) || !tt_mem_writable(lpDevModeA, dst_total))
        return nullptr;

    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    static void *w2m_s;
    auto w2m = (w2m_t)tt_cached_builtin(&w2m_s, "kernel32", "WideCharToMultiByte");
    auto conv_name = [&](const WCHAR *src, char *dst) {
        size_t wlen = 0;
        while (wlen < 32 && src[wlen]) wlen++;
        if (wlen && w2m) {
            int n = w2m(0 /* CP_ACP */, 0, src, (int)wlen, dst, 31, nullptr, nullptr);
            dst[n > 0 && n < 32 ? n : (n >= 32 ? 31 : 0)] = '\0';
        } else {
            size_t n = std::min(wlen, (size_t)31);
            for (size_t i = 0; i < n; i++) dst[i] = src[i] < 0x80 ? (char)src[i] : '?';
            dst[n] = '\0';
        }
    };

    DEVMODEA_ dst_a{};
    conv_name(src_w.dmDeviceName, dst_a.dmDeviceName);
    const size_t mid_len = std::min(avail_w, (size_t)offsetof(DEVMODEW_, dmFormName)) - offsetof(DEVMODEW_, dmSpecVersion);
    memcpy(&dst_a.dmSpecVersion, &src_w.dmSpecVersion, mid_len);
    dst_a.dmSize = (WORD)size_a;
    dst_a.dmDriverExtra = extra;
    if (avail_w >= form_end_w) {
        conv_name(src_w.dmFormName, dst_a.dmFormName);
        const size_t tail_len = avail_w - offsetof(DEVMODEW_, dmLogPixels);
        if (tail_len)
            memcpy(&dst_a.dmLogPixels, &src_w.dmLogPixels, tail_len);
    }
    if (!tt_mem_writable(lpDevModeA, dst_total)) return nullptr;
    if (!tt_poke_copy(lpDevModeA, &dst_a, size_a)) return nullptr;
    if (extra && !tt_poke_copy((BYTE *)lpDevModeA + size_a, extra_buf.data(), extra)) return nullptr;
    return lpDevModeA;
}

static bool atl_copy_guest_wstr(const WCHAR *src, std::u16string &out)
{
    return tt_peek_guest_wstr(src, out);
}

static WINAPI HRESULT tt_AtlSetErrorInfo(const GUID *pclsid, const WCHAR *lpszDesc, DWORD dwHelpID,
                                         const WCHAR *lpszHelpFile, const GUID *piid, HRESULT hRes, HINSTANCE hInst)
{
    typedef HRESULT (WINAPI *cei_t)(ICreateErrorInfo_ **);
    typedef HRESULT (WINAPI *sei_t)(ULONG, tt::IUnknown *);
    typedef HRESULT (WINAPI *pfc_t)(const GUID *, WCHAR **);
    typedef int     (WINAPI *lsw_t)(HINSTANCE, UINT, WCHAR *, int);
    typedef DWORD   (WINAPI *fmw_t)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *);
    static void *cei_s, *sei_s, *pfc_s, *lsw_s, *fmw_s;
    auto cei  = (cei_t)tt_cached_builtin(&cei_s, "oleaut32", "CreateErrorInfo");
    auto sei  = (sei_t)tt_cached_builtin(&sei_s, "oleaut32", "SetErrorInfo");
    auto pfc  = (pfc_t)tt_cached_builtin(&pfc_s, "ole32", "ProgIDFromCLSID");
    auto lsw  = (lsw_t)tt_cached_builtin(&lsw_s, "user32", "LoadStringW");
    auto fmw  = (fmw_t)tt_cached_builtin(&fmw_s, "kernel32", "FormatMessageW");

    const HRESULT ret = (hRes == 0) ? DISP_E_EXCEPTION_ : hRes;
    ICreateErrorInfo_ *pcei = nullptr;
    if (!cei || cei(&pcei) < 0 || !pcei) return ret;

    GUID g_iid{};
    if (tt_probe_read_guid(piid, &g_iid))
        pcei->SetGUID(&g_iid);

    GUID g_clsid{};
    if (tt_probe_read_guid(pclsid, &g_clsid) && pfc) {
        WCHAR *progid = nullptr;
        if (pfc(&g_clsid, &progid) == S_OK && progid) {
            pcei->SetSource(progid);
            tt_CoTaskMemFree(progid);
        }
    }

    WCHAR buf[512] = {};
    std::u16string desc_copy;
    const WCHAR *desc = nullptr;
    if (lpszDesc) {
        if (((uintptr_t)lpszDesc >> 16) == 0) {
            if (lsw && lsw(hInst, (UINT)(uintptr_t)lpszDesc, buf, 512) > 0) desc = buf;
        } else if (atl_copy_guest_wstr(lpszDesc, desc_copy)) {
            desc = (const WCHAR *)desc_copy.c_str();
        }
    } else if (hRes != 0 && fmw) {
        DWORD n = fmw(0x1000u /* FORMAT_MESSAGE_FROM_SYSTEM */ | 0x200u /* FORMAT_MESSAGE_IGNORE_INSERTS */,
                      nullptr, (DWORD)hRes, 0, buf, 512, nullptr);
        if (n > 0) desc = buf;
    }
    if (desc) pcei->SetDescription(desc);

    std::u16string help_copy;
    if (lpszHelpFile && atl_copy_guest_wstr(lpszHelpFile, help_copy))
        pcei->SetHelpFile((const WCHAR *)help_copy.c_str());
    pcei->SetHelpContext(dwHelpID);

    tt::IUnknown *pei = nullptr;
    if (pcei->QueryInterface(IID_IErrorInfo_, (void **)&pei) == S_OK && pei) {
        if (sei) sei(0, pei);
        pei->Release();
    }
    pcei->Release();
    return ret;
}

static WINAPI HRESULT tt_AtlModuleRegisterServer(ATL_MODULEW_ *pM, BOOL bRegTypeLib, const GUID *pCLSID)
{
    void *obj_map_raw = nullptr;
    if (!pM || !tt_peek_ptr(&pM->m_pObjMap, &obj_map_raw))
        return E_INVALIDARG;
    auto *obj_map = static_cast<ATL_OBJMAP_ENTRYW_ *>(obj_map_raw);
    GUID filter_clsid = {};
    if (pCLSID && !tt_probe_read_guid(pCLSID, &filter_clsid)) return E_INVALIDARG;
    if (obj_map) {
        for (ATL_OBJMAP_ENTRYW_ *e = obj_map;; e++) {
            ATL_OBJMAP_ENTRYW_ ent{};
            if (!tt_peek_copy(&ent, e, sizeof(ent))) return E_INVALIDARG;
            if (!ent.pclsid) break;
            GUID ent_clsid{};
            if (!tt_probe_read_guid(ent.pclsid, &ent_clsid)) return E_INVALIDARG;
            if (pCLSID && !(ent_clsid == filter_clsid)) continue;
            if (ent.pfnUpdateRegistry) {
                if (!tt_code_callable((const void *)ent.pfnUpdateRegistry)) return E_INVALIDARG;
                HRESULT hr;
                { tt::AppCall app; hr = ent.pfnUpdateRegistry(TRUE); }
                if (hr < 0) return hr;
            }
            if (ent.pfnGetCategoryMap) {
                if (!tt_code_callable((const void *)ent.pfnGetCategoryMap)) return E_INVALIDARG;
                const ATL_CATMAP_ENTRY_ *cat;
                { tt::AppCall app; cat = ent.pfnGetCategoryMap(); }
                tt_AtlRegisterClassCategoriesHelper(&ent_clsid, cat, TRUE);
            }
        }
    }
    if (bRegTypeLib) return tt_AtlModuleRegisterTypeLib(pM, nullptr);
    return S_OK;
}

static WINAPI HRESULT tt_AtlModuleUnregisterServerEx(ATL_MODULEW_ *pM, BOOL bUnRegTypeLib, const GUID *pCLSID)
{
    void *obj_map_raw = nullptr;
    if (!pM || !tt_peek_ptr(&pM->m_pObjMap, &obj_map_raw))
        return E_INVALIDARG;
    auto *obj_map = static_cast<ATL_OBJMAP_ENTRYW_ *>(obj_map_raw);
    GUID filter_clsid = {};
    if (pCLSID && !tt_probe_read_guid(pCLSID, &filter_clsid)) return E_INVALIDARG;
    if (obj_map) {
        for (ATL_OBJMAP_ENTRYW_ *e = obj_map;; e++) {
            ATL_OBJMAP_ENTRYW_ ent{};
            if (!tt_peek_copy(&ent, e, sizeof(ent))) return E_INVALIDARG;
            if (!ent.pclsid) break;
            GUID ent_clsid{};
            if (!tt_probe_read_guid(ent.pclsid, &ent_clsid)) return E_INVALIDARG;
            if (pCLSID && !(ent_clsid == filter_clsid)) continue;
            if (ent.pfnGetCategoryMap) {
                if (!tt_code_callable((const void *)ent.pfnGetCategoryMap)) return E_INVALIDARG;
                const ATL_CATMAP_ENTRY_ *cat;
                { tt::AppCall app; cat = ent.pfnGetCategoryMap(); }
                tt_AtlRegisterClassCategoriesHelper(&ent_clsid, cat, FALSE);
            }
            if (ent.pfnUpdateRegistry) {
                if (!tt_code_callable((const void *)ent.pfnUpdateRegistry)) return E_INVALIDARG;
                HRESULT hr;
                { tt::AppCall app; hr = ent.pfnUpdateRegistry(FALSE); }
                if (hr < 0) return hr;
            }
        }
    }
    if (bUnRegTypeLib) return tt_AtlModuleUnRegisterTypeLib(pM, nullptr);
    return S_OK;
}

static WINAPI HRESULT tt_AtlModuleUnregisterServer(ATL_MODULEW_ *pM, const GUID *pCLSID)
{
    return tt_AtlModuleUnregisterServerEx(pM, FALSE, pCLSID);
}

static WINAPI HRESULT tt_AtlModuleUpdateRegistryFromResourceD(ATL_MODULEW_ *pM, const WCHAR *lpszRes, BOOL bRegister,
                                                              ATL_REGMAP_ENTRY_ *pMapEntries, IRegistrar_ *pReg)
{
    HINSTANCE hInst = nullptr;
    if (!pM || !lpszRes || !tt_peek_ptr(&pM->m_hInst, &hInst))
        return E_INVALIDARG;
    IRegistrar_ *reg = pReg;
    bool owned = false;
    if (!reg) {
        reg = new (std::nothrow) Registrar();
        if (!reg) return E_OUTOFMEMORY;
        owned = true;
    } else if (!tt_probe_com_iface(reg, 13, true)) {
        return E_INVALIDARG;
    }
    tt::UnwindUndo reg_u(owned ? (void *)reg : nullptr, [](void *x) { if (x) static_cast<IRegistrar_ *>(x)->Release(); });
    struct RegScratch {
        WCHAR kmod[7];
        WCHAR ktype[9];
        WCHAR modpath[1];
    };
    typedef DWORD (WINAPI *gmf_t)(HMODULE, WCHAR *, DWORD);
    static void *s;
    auto gmf = (gmf_t)tt_cached_builtin(&s, "kernel32", "GetModuleFileNameW");
    auto alloc_sc = [](DWORD cap) -> RegScratch * {
        size_t path_bytes = 0, total = 0;
        if (!tt::checked_mul((size_t)cap, sizeof(WCHAR), &path_bytes) ||
            !tt::checked_add(offsetof(RegScratch, modpath), path_bytes, &total))
            return nullptr;
        return (RegScratch *)tt_heap_alloc(total, true);
    };
    DWORD mod_cap = MAX_PATH;
    RegScratch *sc = alloc_sc(mod_cap);
    if (!sc) {
        if (owned) reg->Release();
        return E_OUTOFMEMORY;
    }
    if (gmf) {
        for (;;) {
            DWORD n = gmf(hInst, sc->modpath, mod_cap);
            if (n < mod_cap) break;
            if (mod_cap > UINT32_MAX / 2u) {
                tt_heap_free(sc);
                if (owned) reg->Release();
                return E_OUTOFMEMORY;
            }
            DWORD next_cap = mod_cap * 2u;
            RegScratch *next_sc = alloc_sc(next_cap);
            if (!next_sc) {
                tt_heap_free(sc);
                if (owned) reg->Release();
                return E_OUTOFMEMORY;
            }
            tt_heap_free(sc);
            sc = next_sc;
            mod_cap = next_cap;
        }
    }
    tt::UnwindUndo sc_u(sc, [](void *p) { tt_heap_free(p); });
    static const WCHAR kmod[] = { 'M','O','D','U','L','E',0 };
    static const WCHAR ktype[] = { 'R','E','G','I','S','T','R','Y',0 };
    memcpy(sc->kmod, kmod, sizeof(kmod));
    memcpy(sc->ktype, ktype, sizeof(ktype));
    { tt::AppCall app; reg->AddReplacement(sc->kmod, sc->modpath); }
    if (pMapEntries) {
        for (ATL_REGMAP_ENTRY_ *e = pMapEntries;; e++) {
            ATL_REGMAP_ENTRY_ ent{};
            if (!tt_peek_copy(&ent, e, sizeof(ent)) || !ent.szKey) break;
            if (ent.szData) { tt::AppCall app; reg->AddReplacement(ent.szKey, ent.szData); }
        }
    }
    HRESULT hr;
    if ((uintptr_t)lpszRes <= 0xFFFFu) {
        tt::AppCall app;
        hr = bRegister ? reg->ResourceRegister(sc->modpath, (UINT)(uintptr_t)lpszRes, sc->ktype)
                       : reg->ResourceUnregister(sc->modpath, (UINT)(uintptr_t)lpszRes, sc->ktype);
    } else {
        tt::AppCall app;
        hr = bRegister ? reg->ResourceRegisterSz(sc->modpath, lpszRes, sc->ktype)
                       : reg->ResourceUnregisterSz(sc->modpath, lpszRes, sc->ktype);
    }
    sc_u.end();
    tt_heap_free(sc);
    reg_u.end();
    if (owned) reg->Release();
    return hr;
}

static WINAPI WORD tt_AtlModuleRegisterWndClassInfoW(ATL_MODULEW_ *pm, ATL_WNDCLASSINFOW_ *wci, WNDPROC_ *pProc)
{
    if (!pm || !wci ||
        !tt_mem_writable(pm, offsetof(ATL_MODULEW_, m_csWindowCreate) + sizeof(ATL_CS)) ||
        !tt_mem_writable(wci, sizeof(*wci)) ||
        (pProc && !tt_mem_writable(pProc, sizeof(*pProc))))
        return 0;
    WORD atom = 0;
    if (!tt_peek_copy(&atom, &wci->m_atom, sizeof atom)) return 0;
    if (!atom) {
        tt::UnwindUndo cs_undo(nullptr, [](void *p) { if (p) atl_cs_leave((ATL_CS *)p); }, false);
        atl_cs_enter(&pm->m_csWindowCreate);
        cs_undo.held(&pm->m_csWindowCreate);
        ATL_WNDCLASSINFOW_ local_wci{};
        HINSTANCE hInst = nullptr, hInstRes = nullptr;
        bool ok = tt_peek_copy(&local_wci, wci, sizeof local_wci) &&
                  tt_peek_copy(&hInst, &pm->m_hInst, sizeof hInst) &&
                  tt_peek_copy(&hInstRes, &pm->m_hInstResource, sizeof hInstRes);
        if (ok && !local_wci.m_atom) {
            typedef BOOL (WINAPI *gci_t)(HINSTANCE, const WCHAR *, WNDCLASSEXW_ *);
            typedef WORD (WINAPI *rcx_t)(const WNDCLASSEXW_ *);
            typedef HCURSOR (WINAPI *lc_t)(HINSTANCE, const WCHAR *);
            static void *gci_s, *rcx_s, *lc_s;
            auto gci = (gci_t)tt_cached_builtin(&gci_s, "user32", "GetClassInfoExW");
            auto rcx = (rcx_t)tt_cached_builtin(&rcx_s, "user32", "RegisterClassExW");
            auto lc  = (lc_t)tt_cached_builtin(&lc_s, "user32", "LoadCursorW");
            if (local_wci.m_lpszOrigName && gci) {
                WNDPROC_ orig_proc = local_wci.m_wc.lpfnWndProc;
                const WCHAR *orig_name = local_wci.m_wc.lpszClassName;
                if (gci(nullptr, local_wci.m_lpszOrigName, &local_wci.m_wc)) {
                    local_wci.pWndProc = local_wci.m_wc.lpfnWndProc;
                    local_wci.m_wc.lpfnWndProc = orig_proc;
                    local_wci.m_wc.lpszClassName = orig_name;
                    local_wci.m_wc.style &= ~0x4000u /* CS_GLOBALCLASS */;
                }
            }
            local_wci.m_wc.hInstance = hInst;
            bool auto_name = false;
            if (!local_wci.m_wc.lpszClassName) {
                char tmp[32];
                snprintf(tmp, sizeof(tmp), "ATL:%0*llX", (int)(sizeof(void *) * 2), (unsigned long long)(uintptr_t)&wci->m_wc);
                size_t max_chars = sizeof(local_wci.m_szAutoName) / sizeof(WCHAR);
                size_t i = 0;
                for (; i + 1 < max_chars && tmp[i]; i++)
                    local_wci.m_szAutoName[i] = (WCHAR)(unsigned char)tmp[i];
                local_wci.m_szAutoName[i] = 0;
                local_wci.m_wc.lpszClassName = local_wci.m_szAutoName;
                auto_name = true;
            }
            if (!local_wci.m_wc.hCursor && local_wci.m_lpszCursorID && lc)
                local_wci.m_wc.hCursor = lc(local_wci.m_bSystemCursor ? nullptr : hInstRes, local_wci.m_lpszCursorID);
            if (!local_wci.m_wc.cbSize) local_wci.m_wc.cbSize = sizeof(WNDCLASSEXW_);
            if (rcx) local_wci.m_atom = rcx(&local_wci.m_wc);
            if (auto_name) local_wci.m_wc.lpszClassName = wci->m_szAutoName;
            if (tt_mem_writable(wci, sizeof(*wci)))
                (void)tt_poke_copy(wci, &local_wci, sizeof local_wci);
        }
        cs_undo.end();
        atl_cs_leave(&pm->m_csWindowCreate);
    }
    WNDPROC_ wp = nullptr;
    atom = 0;
    if (pProc && tt_peek_copy(&wp, &wci->pWndProc, sizeof wp) && wp && tt_mem_writable(pProc, sizeof(*pProc)))
        (void)tt_poke_copy(pProc, &wp, sizeof wp);
    (void)tt_peek_copy(&atom, &wci->m_atom, sizeof atom);
    return atom;
}

static WINAPI WORD tt_AtlModuleRegisterWndClassInfoA(ATL_MODULEW_ *pm, ATL_WNDCLASSINFOA_ *wci, WNDPROC_ *pProc)
{
    if (!pm || !wci ||
        !tt_mem_writable(pm, offsetof(ATL_MODULEW_, m_csWindowCreate) + sizeof(ATL_CS)) ||
        !tt_mem_writable(wci, sizeof(*wci)) ||
        (pProc && !tt_mem_writable(pProc, sizeof(*pProc))))
        return 0;
    WORD atom = 0;
    if (!tt_peek_copy(&atom, &wci->m_atom, sizeof atom)) return 0;
    if (!atom) {
        tt::UnwindUndo cs_undo(nullptr, [](void *p) { if (p) atl_cs_leave((ATL_CS *)p); }, false);
        atl_cs_enter(&pm->m_csWindowCreate);
        cs_undo.held(&pm->m_csWindowCreate);
        ATL_WNDCLASSINFOA_ local_wci{};
        HINSTANCE hInst = nullptr, hInstRes = nullptr;
        bool ok = tt_peek_copy(&local_wci, wci, sizeof local_wci) &&
                  tt_peek_copy(&hInst, &pm->m_hInst, sizeof hInst) &&
                  tt_peek_copy(&hInstRes, &pm->m_hInstResource, sizeof hInstRes);
        if (ok && !local_wci.m_atom) {
            typedef BOOL (WINAPI *gci_t)(HINSTANCE, const char *, WNDCLASSEXA_ *);
            typedef WORD (WINAPI *rcx_t)(const WNDCLASSEXA_ *);
            typedef HCURSOR (WINAPI *lc_t)(HINSTANCE, const char *);
            static void *gci_s, *rcx_s, *lc_s;
            auto gci = (gci_t)tt_cached_builtin(&gci_s, "user32", "GetClassInfoExA");
            auto rcx = (rcx_t)tt_cached_builtin(&rcx_s, "user32", "RegisterClassExA");
            auto lc  = (lc_t)tt_cached_builtin(&lc_s, "user32", "LoadCursorA");
            if (local_wci.m_lpszOrigName && gci) {
                WNDPROC_ orig_proc = local_wci.m_wc.lpfnWndProc;
                const char *orig_name = local_wci.m_wc.lpszClassName;
                if (gci(nullptr, local_wci.m_lpszOrigName, &local_wci.m_wc)) {
                    local_wci.pWndProc = local_wci.m_wc.lpfnWndProc;
                    local_wci.m_wc.lpfnWndProc = orig_proc;
                    local_wci.m_wc.lpszClassName = orig_name;
                    local_wci.m_wc.style &= ~0x4000u;
                }
            }
            local_wci.m_wc.hInstance = hInst;
            bool auto_name = false;
            if (!local_wci.m_wc.lpszClassName) {
                snprintf(local_wci.m_szAutoName, sizeof(local_wci.m_szAutoName), "ATL:%0*llX",
                         (int)(sizeof(void *) * 2), (unsigned long long)(uintptr_t)&wci->m_wc);
                local_wci.m_wc.lpszClassName = local_wci.m_szAutoName;
                auto_name = true;
            }
            if (!local_wci.m_wc.hCursor && local_wci.m_lpszCursorID && lc)
                local_wci.m_wc.hCursor = lc(local_wci.m_bSystemCursor ? nullptr : hInstRes, local_wci.m_lpszCursorID);
            if (!local_wci.m_wc.cbSize) local_wci.m_wc.cbSize = sizeof(WNDCLASSEXA_);
            if (rcx) local_wci.m_atom = rcx(&local_wci.m_wc);
            if (auto_name) local_wci.m_wc.lpszClassName = wci->m_szAutoName;
            if (tt_mem_writable(wci, sizeof(*wci)))
                (void)tt_poke_copy(wci, &local_wci, sizeof local_wci);
        }
        cs_undo.end();
        atl_cs_leave(&pm->m_csWindowCreate);
    }
    WNDPROC_ wp = nullptr;
    atom = 0;
    if (pProc && tt_peek_copy(&wp, &wci->pWndProc, sizeof wp) && wp && tt_mem_writable(pProc, sizeof(*pProc)))
        (void)tt_poke_copy(pProc, &wp, sizeof wp);
    (void)tt_peek_copy(&atom, &wci->m_atom, sizeof atom);
    return atom;
}

/* ------------------------------------------------------------------ ATL AxWin / ActiveX Hosting */

static WINAPI BOOL tt_AtlAxWinInit(void)
{
    tt::SysvScopedLock lk(g_ax_lock);
    if (g_ax_win_atom) return (BOOL)g_ax_win_atom;
    typedef WORD (WINAPI *rcx_t)(const WNDCLASSEXW_ *);
    typedef BOOL (WINAPI *gci_t)(HINSTANCE, const WCHAR *, WNDCLASSEXW_ *);
    static void *s, *s_gci;
    auto rcx = (rcx_t)tt_cached_builtin(&s, "user32", "RegisterClassExW");
    if (!rcx) return FALSE;
    static const WCHAR cls1[] = { 'A','t','l','A','x','W','i','n',0 };
    static const WCHAR cls2[] = { 'A','t','l','A','x','W','i','n','L','i','c',0 };
    WNDCLASSEXW_ wc = {};
    wc.cbSize = sizeof(wc);
    wc.style = 0x4000u /* CS_GLOBALCLASS */;
    wc.lpfnWndProc = atl_ax_wndproc;
    wc.hbrBackground = (HBRUSH)(ULONG_PTR)6 /* COLOR_WINDOW + 1 */;
    wc.lpszClassName = cls1;
    WORD atom = rcx(&wc);
    if (!atom) {
        auto gci = (gci_t)tt_cached_builtin(&s_gci, "user32", "GetClassInfoExW");
        WNDCLASSEXW_ cur = {};
        cur.cbSize = sizeof(cur);
        if (gci) atom = (WORD)gci(nullptr, cls1, &cur);
    }
    wc.lpszClassName = cls2;
    WORD atom2 = rcx(&wc);
    ensure_atl_msgs();
    g_ax_win_atom = atom ? atom : (atom2 ? atom2 : (WORD)1);
    return (BOOL)g_ax_win_atom;
}

static BOOL atl_is_window(HWND hWnd)
{
    typedef BOOL (WINAPI *iw_t)(HWND);
    static void *s;
    auto iw = (iw_t)tt_cached_builtin(&s, "user32", "IsWindow");
    return iw ? iw(hWnd) : FALSE;
}

static WINAPI HRESULT tt_AtlAxAttachControl(tt::IUnknown *pControl, HWND hWnd, tt::IUnknown **ppUnkContainer)
{
    if (!pControl) {
        tt_set_last_error(1411 /* ERROR_CLASS_ALREADY_EXISTS */);
        return E_INVALIDARG;
    }
    if (ppUnkContainer && !tt::com_clear(ppUnkContainer)) return E_POINTER;
    if (hWnd && !atl_is_window(hWnd)) return S_FALSE;
    if (!tt_probe_com_iface(pControl, 3, true)) return E_INVALIDARG;
    auto *host = new (std::nothrow) AxHostWindow(hWnd);
    if (!host) return E_OUTOFMEMORY;
    tt::UnwindUndo host_u(host, [](void *x) { static_cast<AxHostWindow *>(x)->Release(); });
    HRESULT hr = host->AttachControl(pControl, hWnd);
    if ((hr == S_OK || hr == S_FALSE) && ppUnkContainer) {
        tt::IUnknown *u = static_cast<tt::IUnknown *>(host);
        host->AddRef();
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppUnkContainer), u)) {
            host->Release();
            hr = E_POINTER;
        }
    }
    host_u.end();
    host->Release();
    return hr;
}

static WINAPI HRESULT tt_AtlAxCreateControlEx(const WCHAR *lpszName, HWND hWnd, IStream_ *pStream,
                                              tt::IUnknown **ppUnkContainer, tt::IUnknown **ppUnkControl,
                                              const GUID *iidSink, tt::IUnknown *punkSink)
{
    if (ppUnkContainer && !tt_mem_writable(ppUnkContainer, sizeof(*ppUnkContainer))) return E_POINTER;
    if (ppUnkControl && !tt_mem_writable(ppUnkControl, sizeof(*ppUnkControl))) return E_POINTER;
    if (ppUnkContainer && !tt::com_clear(ppUnkContainer)) return E_POINTER;
    if (ppUnkControl && !tt::com_clear(ppUnkControl)) return E_POINTER;
    if (!hWnd) return S_FALSE;
    if (!atl_is_window(hWnd)) {
        tt_set_last_error(0);
        return S_FALSE;
    }
    GUID sink_iid = IID_IUnknown;
    if (iidSink && !tt_probe_read_guid(iidSink, &sink_iid)) return E_INVALIDARG;
    auto *host = new (std::nothrow) AxHostWindow(hWnd);
    if (!host) return E_OUTOFMEMORY;
    tt::UnwindUndo host_u(host, [](void *x) { static_cast<AxHostWindow *>(x)->Release(); });
    tt::IUnknown *ctrl_out = nullptr;
    HRESULT hr = host->CreateControlEx(lpszName, hWnd, pStream, ppUnkControl ? &ctrl_out : nullptr, sink_iid, punkSink);
    tt::UnwindUndo ctrl_u(ctrl_out, [](void *x) { if (x) tt::com_release_safe(static_cast<tt::IUnknown *>(x)); });
    if (hr == S_OK) {
        if (ppUnkContainer) {
            tt::IUnknown *u = static_cast<tt::IUnknown *>(host);
            host->AddRef();
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppUnkContainer), u)) {
                host->Release();
                ctrl_u.end();
                if (ctrl_out) tt::com_release_safe(ctrl_out);
                hr = E_POINTER;
            }
        }
        if (hr == S_OK && ppUnkControl) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(ppUnkControl), ctrl_out)) {
                if (ppUnkContainer) {
                    (void)tt::com_clear(ppUnkContainer);
                    host->Release();
                }
                ctrl_u.end();
                if (ctrl_out) tt::com_release_safe(ctrl_out);
                hr = E_POINTER;
            }
        }
    } else if (ctrl_out) {
        ctrl_u.end();
        tt::com_release_safe(ctrl_out);
    }
    ctrl_u.end();
    host_u.end();
    host->Release();
    return hr;
}

static WINAPI HRESULT tt_AtlAxCreateControl(const WCHAR *lpszName, HWND hWnd, IStream_ *pStream, tt::IUnknown **ppUnkContainer)
{
    return tt_AtlAxCreateControlEx(lpszName, hWnd, pStream, ppUnkContainer, nullptr, nullptr, nullptr);
}

static WINAPI HRESULT tt_AtlAxGetControl(HWND hWnd, tt::IUnknown **pp)
{
    if (!tt::com_clear(pp)) return E_POINTER;
    if (!atl_is_window(hWnd)) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return E_FAIL;
    }
    tt::ComBoxNode<tt::IUnknown> *ctrl = nullptr;
    {
        tt::SysvScopedLock lk(g_ax_lock);
        auto it = g_ax_hosts.find(hWnd);
        if (it != g_ax_hosts.end() && it->second.control) {
            ctrl = it->second.control;
            ctrl->pin();
        }
    }
    if (!ctrl) return E_FAIL;
    tt::UnwindUndo ctrl_u(ctrl, release_ax_node);
    tt::IUnknown *p = ctrl->ptr;
    HRESULT hr = S_OK;
    if (!tt::com_addref_safe(p)) {
        hr = E_FAIL;
    } else if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), p)) {
        tt::com_release_safe(p);
        hr = E_POINTER;
    }
    ctrl_u.end();
    ctrl->release();
    return hr;
}

static WINAPI HRESULT tt_AtlAxGetHost(HWND hWnd, tt::IUnknown **pp)
{
    if (!tt::com_clear(pp)) return E_POINTER;
    if (!atl_is_window(hWnd)) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return E_FAIL;
    }
    tt::ComBoxNode<tt::IUnknown> *host = nullptr;
    {
        tt::SysvScopedLock lk(g_ax_lock);
        auto it = g_ax_hosts.find(hWnd);
        if (it != g_ax_hosts.end() && it->second.host) {
            host = it->second.host;
            host->pin();
        }
    }
    if (!host) return E_FAIL;
    tt::UnwindUndo host_u(host, release_ax_node);
    tt::IUnknown *p = host->ptr;
    HRESULT hr = S_OK;
    if (!tt::com_addref_safe(p)) {
        hr = E_FAIL;
    } else if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), p)) {
        tt::com_release_safe(p);
        hr = E_POINTER;
    }
    host_u.end();
    host->release();
    return hr;
}

static WINAPI HWND tt_AtlAxCreateDialogW(HINSTANCE hInstance, const WCHAR *lpTemplateName, HWND hWndParent, DLGPROC_ lpDialogProc, LPARAM dwInitParam)
{
    tt_AtlAxWinInit();
    typedef HWND (WINAPI *cdp_t)(HINSTANCE, const WCHAR *, HWND, DLGPROC_, LPARAM);
    static void *s;
    auto cdp = (cdp_t)tt_cached_builtin(&s, "user32", "CreateDialogParamW");
    return cdp ? cdp(hInstance, lpTemplateName, hWndParent, lpDialogProc, dwInitParam) : nullptr;
}

static WINAPI HWND tt_AtlAxCreateDialogA(HINSTANCE hInstance, const char *lpTemplateName, HWND hWndParent, DLGPROC_ lpDialogProc, LPARAM dwInitParam)
{
    tt_AtlAxWinInit();
    typedef HWND (WINAPI *cdp_t)(HINSTANCE, const char *, HWND, DLGPROC_, LPARAM);
    static void *s;
    auto cdp = (cdp_t)tt_cached_builtin(&s, "user32", "CreateDialogParamA");
    return cdp ? cdp(hInstance, lpTemplateName, hWndParent, lpDialogProc, dwInitParam) : nullptr;
}

static WINAPI INT_PTR tt_AtlAxDialogBoxW(HINSTANCE hInstance, const WCHAR *lpTemplateName, HWND hWndParent, DLGPROC_ lpDialogProc, LPARAM dwInitParam)
{
    tt_AtlAxWinInit();
    typedef INT_PTR (WINAPI *dbp_t)(HINSTANCE, const WCHAR *, HWND, DLGPROC_, LPARAM);
    static void *s;
    auto dbp = (dbp_t)tt_cached_builtin(&s, "user32", "DialogBoxParamW");
    return dbp ? dbp(hInstance, lpTemplateName, hWndParent, lpDialogProc, dwInitParam) : -1;
}

static WINAPI INT_PTR tt_AtlAxDialogBoxA(HINSTANCE hInstance, const char *lpTemplateName, HWND hWndParent, DLGPROC_ lpDialogProc, LPARAM dwInitParam)
{
    tt_AtlAxWinInit();
    typedef INT_PTR (WINAPI *dbp_t)(HINSTANCE, const char *, HWND, DLGPROC_, LPARAM);
    static void *s;
    auto dbp = (dbp_t)tt_cached_builtin(&s, "user32", "DialogBoxParamA");
    return dbp ? dbp(hInstance, lpTemplateName, hWndParent, lpDialogProc, dwInitParam) : -1;
}

/* ------------------------------------------------------------------ ATL DLL COM Entrypoints */

static WINAPI HRESULT tt_atl_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_atl_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_atl_DllUnregisterServer(void) { return S_OK; }

static WINAPI HRESULT tt_atl_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID clsid{}, iid{};
    if (!tt_probe_read_guid(rclsid, &clsid) || !tt_probe_read_guid(riid, &iid))
        return E_INVALIDARG;
    if (clsid == CLSID_Registrar_) {
        auto *cf = new (std::nothrow) RegistrarFactory();
        if (!cf) return E_OUTOFMEMORY;
        HRESULT hr = cf->QueryInterface(iid, ppv);
        cf->Release();
        return hr;
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

TT_EXPORTS("atl", atl,
    { "DllCanUnloadNow",    (void *)tt_atl_DllCanUnloadNow },
    { "DllGetClassObject",  (void *)tt_atl_DllGetClassObject },
    { "DllRegisterServer",  (void *)tt_atl_DllRegisterServer },
    { "DllUnregisterServer",(void *)tt_atl_DllUnregisterServer },
    TT_X(AtlAdvise), TT_X(AtlUnadvise),
    TT_X(AtlFreeMarshalStream), TT_X(AtlMarshalPtrInProc), TT_X(AtlUnmarshalPtr),
    TT_X(AtlModuleGetClassObject), TT_X(AtlModuleInit), TT_X(AtlModuleRegisterClassObjects),
    TT_X(AtlModuleRegisterServer), TT_X(AtlModuleRegisterTypeLib), TT_X(AtlModuleUnRegisterTypeLib),
    TT_X(AtlModuleRevokeClassObjects),
    TT_X(AtlModuleTerm), TT_X(AtlModuleUnregisterServer), TT_X(AtlModuleUnregisterServerEx),
    TT_X(AtlModuleUpdateRegistryFromResourceD), TT_X(AtlModuleAddTermFunc), TT_X(AtlModuleLoadTypeLib),
    TT_X(AtlModuleAddCreateWndData), TT_X(AtlModuleExtractCreateWndData),
    TT_X(AtlModuleRegisterWndClassInfoW), TT_X(AtlModuleRegisterWndClassInfoA),
    TT_X(AtlWaitWithMessageLoop), TT_X(AtlCreateTargetDC), TT_X(AtlDevModeW2A), TT_X(AtlSetErrorInfo),
    TT_X(AtlHiMetricToPixel), TT_X(AtlPixelToHiMetric),
    TT_X(AtlComPtrAssign), TT_X(AtlComQIPtrAssign), TT_X(AtlInternalQueryInterface),
    TT_X(AtlGetVersion), TT_X(AtlRegisterClassCategoriesHelper), TT_X(AtlGetObjectSourceInterface),
    TT_X(AtlIPersistStreamInit_Load), TT_X(AtlIPersistStreamInit_Save),
    TT_X(AtlIPersistPropertyBag_Load), TT_X(AtlIPersistPropertyBag_Save),
    TT_X(AtlAxWinInit), TT_X(AtlAxAttachControl), TT_X(AtlAxCreateControl), TT_X(AtlAxCreateControlEx),
    TT_X(AtlAxGetControl), TT_X(AtlAxGetHost),
    TT_X(AtlAxCreateDialogW), TT_X(AtlAxCreateDialogA),
    TT_X(AtlAxDialogBoxW), TT_X(AtlAxDialogBoxA),
    /* Win11 26100 atl.dll ordinals (#1-#4, #10-#32, #34-#58) */
    { "#1",  (void *)tt_atl_DllCanUnloadNow },
    { "#2",  (void *)tt_atl_DllGetClassObject },
    { "#3",  (void *)tt_atl_DllRegisterServer },
    { "#4",  (void *)tt_atl_DllUnregisterServer },
    { "#10", (void *)tt_AtlAdvise },
    { "#11", (void *)tt_AtlUnadvise },
    { "#12", (void *)tt_AtlFreeMarshalStream },
    { "#13", (void *)tt_AtlMarshalPtrInProc },
    { "#14", (void *)tt_AtlUnmarshalPtr },
    { "#15", (void *)tt_AtlModuleGetClassObject },
    { "#16", (void *)tt_AtlModuleInit },
    { "#17", (void *)tt_AtlModuleRegisterClassObjects },
    { "#18", (void *)tt_AtlModuleRegisterServer },
    { "#19", (void *)tt_AtlModuleRegisterTypeLib },
    { "#20", (void *)tt_AtlModuleRevokeClassObjects },
    { "#21", (void *)tt_AtlModuleTerm },
    { "#22", (void *)tt_AtlModuleUnregisterServer },
    { "#23", (void *)tt_AtlModuleUpdateRegistryFromResourceD },
    { "#24", (void *)tt_AtlWaitWithMessageLoop },
    { "#25", (void *)tt_AtlSetErrorInfo },
    { "#26", (void *)tt_AtlCreateTargetDC },
    { "#27", (void *)tt_AtlHiMetricToPixel },
    { "#28", (void *)tt_AtlPixelToHiMetric },
    { "#29", (void *)tt_AtlDevModeW2A },
    { "#30", (void *)tt_AtlComPtrAssign },
    { "#31", (void *)tt_AtlComQIPtrAssign },
    { "#32", (void *)tt_AtlInternalQueryInterface },
    { "#34", (void *)tt_AtlGetVersion },
    { "#35", (void *)tt_AtlAxDialogBoxW },
    { "#36", (void *)tt_AtlAxDialogBoxA },
    { "#37", (void *)tt_AtlAxCreateDialogW },
    { "#38", (void *)tt_AtlAxCreateDialogA },
    { "#39", (void *)tt_AtlAxCreateControl },
    { "#40", (void *)tt_AtlAxCreateControlEx },
    { "#41", (void *)tt_AtlAxAttachControl },
    { "#42", (void *)tt_AtlAxWinInit },
    { "#43", (void *)tt_AtlModuleAddCreateWndData },
    { "#44", (void *)tt_AtlModuleExtractCreateWndData },
    { "#45", (void *)tt_AtlModuleRegisterWndClassInfoW },
    { "#46", (void *)tt_AtlModuleRegisterWndClassInfoA },
    { "#47", (void *)tt_AtlAxGetControl },
    { "#48", (void *)tt_AtlAxGetHost },
    { "#49", (void *)tt_AtlRegisterClassCategoriesHelper },
    { "#50", (void *)tt_AtlIPersistStreamInit_Load },
    { "#51", (void *)tt_AtlIPersistStreamInit_Save },
    { "#52", (void *)tt_AtlIPersistPropertyBag_Load },
    { "#53", (void *)tt_AtlIPersistPropertyBag_Save },
    { "#54", (void *)tt_AtlGetObjectSourceInterface },
    { "#55", (void *)tt_AtlModuleUnRegisterTypeLib },
    { "#56", (void *)tt_AtlModuleLoadTypeLib },
    { "#57", (void *)tt_AtlModuleUnregisterServerEx },
    { "#58", (void *)tt_AtlModuleAddTermFunc })
