/*
 * uiautomation.cpp: Windows UI Automation Core (uiautomationcore.dll).
 *
 * Implements the UI Automation C API and COM client/provider infrastructure:
 *  - Provider & HWND bridge: UiaReturnRawElementProvider, UiaHostProviderFromHwnd,
 *    UiaProviderFromIAccessible, UiaHasServerSideProvider, UiaDisconnectProvider,
 *    UiaDisconnectAllProviders, UiaRegisterProviderCallback
 *  - Node, property, runtime ID, navigation, cache & search:
 *    UiaGetRootNode, UiaNodeFromHandle, UiaNodeFromProvider, UiaNodeFromFocus,
 *    UiaNodeRelease, UiaHUiaNodeFromVariant, UiaGetPropertyValue, UiaGetRuntimeId,
 *    UiaGetUpdatedCache, UiaNavigate, UiaFind
 *  - Event subscription & real dispatch (callbacks always invoked outside locks):
 *    UiaClientsAreListening, UiaAddEvent, UiaRemoveEvent, UiaEventAddWindow,
 *    UiaEventRemoveWindow, UiaRaiseAutomationEvent, UiaRaiseAutomationPropertyChangedEvent,
 *    UiaRaiseStructureChangedEvent, UiaRaiseAsyncContentLoadedEvent,
 *    UiaRaiseTextEditTextChangedEvent, UiaRaiseNotificationEvent, UiaRaiseChangesEvent
 *  - Identifiers & sentinels:
 *    UiaLookupId, UiaGetReservedMixedAttributeValue, UiaGetReservedNotSupportedValue
 *  - COM server: CUIAutomation, CUIAutomation8 (IUIAutomation, IUIAutomationElement,
 *    IUIAutomationElementArray, IUIAutomationCondition*, IUIAutomationCacheRequest,
 *    IUIAutomationTreeWalker), DllGetClassObject, DllCanUnloadNow.
 */
#include "titania.h"
#define TT_CACHED_FN(dll, name) ({ static void *slot_ = nullptr; tt_cached_builtin(&slot_, "" dll, "" name); })
#include "com.h"
#include "com_server.h"
#include "oleauto.h"
#include "util/oleaut_decl.h"
#include "user.h"
#include "util/box_vec.h"
#include "util/fiber_tls.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/sent_text.h"
#include "util/stack_room.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/win_id.h"
extern HWND tt_user_focus_window(void);
#include <math.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>
#include <algorithm>
#include <new>
#include <string>
#include <unordered_map>
#include <list>
#include <unordered_set>
#include <vector>

#include "uia_ids.h"
#include "util/com_cold.h"

/* COM interfaces invoked on caller-supplied objects must have external linkage (CLAUDE.md) */
namespace tt_uia {

using tt::IUnknown;

/* ---- UIA Error Codes & Constants ---- */
constexpr HRESULT UIA_E_ELEMENTNOTAVAILABLE_ = (HRESULT)0x80040201;
constexpr HRESULT UIA_E_NOTSUPPORTED_        = (HRESULT)0x80040204;
constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111;

constexpr int UiaAppendRuntimeId_ = 3;
constexpr LPARAM UiaRootObjectId_ = -25;
constexpr DWORD UIA_PFIA_DEFAULT_ = 0x00u;
constexpr DWORD UIA_PFIA_UNWRAP_BRIDGE_ = 0x01u;

/* Common Property IDs */
constexpr int PROP_RuntimeId           = 30000;
constexpr int PROP_BoundingRectangle   = 30001;
constexpr int PROP_ProcessId           = 30002;
constexpr int PROP_ControlType         = 30003;
constexpr int PROP_LocalizedControlType = 30004;
constexpr int PROP_Name                = 30005;
constexpr int PROP_AcceleratorKey      = 30006;
constexpr int PROP_AccessKey           = 30007;
constexpr int PROP_HasKeyboardFocus    = 30008;
constexpr int PROP_IsKeyboardFocusable = 30009;
constexpr int PROP_IsEnabled           = 30010;
constexpr int PROP_AutomationId        = 30011;
constexpr int PROP_ClassName           = 30012;
constexpr int PROP_HelpText            = 30013;
constexpr int PROP_ClickablePoint      = 30014;
constexpr int PROP_Culture             = 30015;
constexpr int PROP_IsControlElement    = 30016;
constexpr int PROP_IsContentElement    = 30017;
constexpr int PROP_LabeledBy           = 30018;
constexpr int PROP_IsPassword          = 30019;
constexpr int PROP_NativeWindowHandle  = 30020;
constexpr int PROP_ItemType            = 30021;
constexpr int PROP_IsOffscreen         = 30022;
constexpr int PROP_Orientation         = 30023;
constexpr int PROP_FrameworkId         = 30024;
constexpr int PROP_IsRequiredForForm   = 30025;
constexpr int PROP_ItemStatus          = 30026;
constexpr int PROP_Value_Value         = 30045;
constexpr int PROP_Legacy_ChildId      = 30091;
constexpr int PROP_Legacy_Name         = 30092;
constexpr int PROP_Legacy_Value        = 30093;
constexpr int PROP_Legacy_Description  = 30094;
constexpr int PROP_Legacy_Role         = 30095;
constexpr int PROP_Legacy_State        = 30096;
constexpr int PROP_Legacy_Help         = 30097;
constexpr int PROP_Legacy_Shortcut     = 30098;
constexpr int PROP_Legacy_DefaultAction = 30100;
constexpr int PROP_AriaRole            = 30101;
constexpr int PROP_AriaProperties      = 30102;
constexpr int PROP_IsDataValidForForm  = 30103;
constexpr int PROP_ProviderDescription = 30107;

/* Common Event IDs */
constexpr int EVT_StructureChanged          = 20002;
constexpr int EVT_AutomationPropertyChanged = 20004;
constexpr int EVT_AutomationFocusChanged    = 20005;
constexpr int EVT_AsyncContentLoaded        = 20006;
constexpr int EVT_TextEdit_TextChanged      = 20032;
constexpr int EVT_Changes                   = 20034;
constexpr int EVT_Notification              = 20035;
constexpr int EVT_ActiveTextPositionChanged = 20036;

/* Common Control Type IDs */
constexpr int CT_Button      = 50000;
constexpr int CT_CheckBox    = 50002;
constexpr int CT_ComboBox    = 50003;
constexpr int CT_Edit        = 50004;
constexpr int CT_Hyperlink   = 50005;
constexpr int CT_Image       = 50006;
constexpr int CT_ListItem    = 50007;
constexpr int CT_List        = 50008;
constexpr int CT_Menu        = 50009;
constexpr int CT_MenuBar     = 50010;
constexpr int CT_MenuItem    = 50011;
constexpr int CT_ProgressBar = 50012;
constexpr int CT_RadioButton = 50013;
constexpr int CT_ScrollBar   = 50014;
constexpr int CT_Slider      = 50015;
constexpr int CT_StatusBar   = 50017;
constexpr int CT_Tab         = 50018;
constexpr int CT_TabItem     = 50019;
constexpr int CT_Text        = 50020;
constexpr int CT_ToolBar     = 50021;
constexpr int CT_ToolTip     = 50022;
constexpr int CT_Tree        = 50023;
constexpr int CT_TreeItem    = 50024;
constexpr int CT_Custom      = 50025;
constexpr int CT_Group       = 50026;
constexpr int CT_Document    = 50030;
constexpr int CT_Window      = 50032;
constexpr int CT_Pane        = 50033;
constexpr int CT_TitleBar    = 50037;

/* Enums matching uiautomationcoreapi.h / uiautomationcore.h */
enum NavigateDirection_ {
    Nav_Parent = 0, Nav_NextSibling = 1, Nav_PreviousSibling = 2, Nav_FirstChild = 3, Nav_LastChild = 4
};
enum ProviderOptions_ {
    ProvOpt_ClientSideProvider     = 0x1,
    ProvOpt_ServerSideProvider     = 0x2,
    ProvOpt_NonClientAreaProvider  = 0x4,
    ProvOpt_OverrideProvider       = 0x8,
    ProvOpt_ProviderOwnsSetFocus   = 0x10,
    ProvOpt_UseComThreading        = 0x20,
    ProvOpt_RefuseNonClientSupport = 0x40,
    ProvOpt_HasNativeIAccessible   = 0x80,
    ProvOpt_UseClientCoordinates   = 0x100
};
enum TreeScope_ {
    Scope_Element     = 0x01,
    Scope_Children    = 0x02,
    Scope_Descendants = 0x04,
    Scope_Parent      = 0x08,
    Scope_Ancestors   = 0x10,
    Scope_Subtree     = 0x07
};
enum ConditionType_ {
    Cond_True = 0, Cond_False = 1, Cond_Property = 2, Cond_And = 3, Cond_Or = 4, Cond_Not = 5
};
enum PropertyConditionFlags_ {
    PCF_None = 0, PCF_IgnoreCase = 1, PCF_MatchSubstring = 2
};
enum EventArgsType_ {
    EvArgs_Simple = 0, EvArgs_PropertyChanged = 1, EvArgs_StructureChanged = 2,
    EvArgs_AsyncContentLoaded = 3, EvArgs_WindowClosed = 4,
    EvArgs_TextEditTextChanged = 5, EvArgs_Changes = 6, EvArgs_Notification = 7
};
enum NormalizeState_ { Norm_None = 0, Norm_View = 1, Norm_Custom = 2 };

/* ---- Exact Windows ABI structs (pinned for both x64 and i386) ---- */

struct UiaRect_ {
    alignas(8) double left;
    double top;
    double width;
    double height;
};
static_assert(sizeof(UiaRect_) == 32, "UiaRect size");

struct UiaCondition_ {
    int ConditionType;
};

struct UiaPropertyCondition_ {
    int ConditionType;
    int PropertyId;
    alignas(8) VARIANT Value;
    int Flags;
};
static_assert(sizeof(UiaPropertyCondition_) == (TT_64 ? 40 : 32), "UiaPropertyCondition size");
static_assert(offsetof(UiaPropertyCondition_, Value) == 8, "UiaPropertyCondition.Value");
static_assert(offsetof(UiaPropertyCondition_, Flags) == (TT_64 ? 32 : 24), "UiaPropertyCondition.Flags");

struct UiaAndOrCondition_ {
    int ConditionType;
    UiaCondition_ **ppConditions;
    int cConditions;
};
static_assert(sizeof(UiaAndOrCondition_) == (TT_64 ? 24 : 12), "UiaAndOrCondition size");

struct UiaNotCondition_ {
    int ConditionType;
    UiaCondition_ *pConditions;
};
static_assert(sizeof(UiaNotCondition_) == (TT_64 ? 16 : 8), "UiaNotCondition size");

struct UiaCacheRequest_ {
    UiaCondition_ *pViewCondition;
    int Scope;
    int *pProperties;
    int cProperties;
    int *pPatterns;
    int cPatterns;
    int automationElementMode;
};
static_assert(sizeof(UiaCacheRequest_) == (TT_64 ? 48 : 28), "UiaCacheRequest size");
static_assert(offsetof(UiaCacheRequest_, automationElementMode) == (TT_64 ? 44 : 24), "UiaCacheRequest.mode");

struct UiaEventArgs_ {
    int Type;
    int EventId;
};
static_assert(sizeof(UiaEventArgs_) == 8, "UiaEventArgs size");

struct UiaPropertyChangedEventArgs_ {
    int Type;
    int EventId;
    int PropertyId;
    alignas(8) VARIANT OldValue;
    alignas(8) VARIANT NewValue;
};
static_assert(sizeof(UiaPropertyChangedEventArgs_) == (TT_64 ? 64 : 48), "UiaPropertyChangedEventArgs size");
static_assert(offsetof(UiaPropertyChangedEventArgs_, OldValue) == 16, "UiaPropertyChangedEventArgs.OldValue");
static_assert(offsetof(UiaPropertyChangedEventArgs_, NewValue) == (TT_64 ? 40 : 32), "UiaPropertyChangedEventArgs.NewValue");

struct UiaStructureChangedEventArgs_ {
    int Type;
    int EventId;
    int StructureChangeType;
    int *pRuntimeId;
    int cRuntimeIdLen;
};
static_assert(sizeof(UiaStructureChangedEventArgs_) == (TT_64 ? 32 : 20), "UiaStructureChangedEventArgs size");

struct UiaTextEditTextChangedEventArgs_ {
    int Type;
    int EventId;
    int TextEditChangeType;
    SAFEARRAY *pTextChange;
};

struct UiaChangeInfo_ {
    int uiaId;
    alignas(8) VARIANT payload;
    alignas(8) VARIANT extraInfo;
};
static_assert(sizeof(UiaChangeInfo_) == (TT_64 ? 56 : 40), "UiaChangeInfo size");
static_assert(offsetof(UiaChangeInfo_, payload) == 8, "UiaChangeInfo.payload");
static_assert(offsetof(UiaChangeInfo_, extraInfo) == (TT_64 ? 32 : 24), "UiaChangeInfo.extraInfo");

struct UiaChangesEventArgs_ {
    int Type;
    int EventId;
    int EventIdCount;
    UiaChangeInfo_ *pUiaChanges;
};

struct UiaAsyncContentLoadedEventArgs_ {
    int Type;
    int EventId;
    int AsyncContentLoadedState;
    alignas(8) double percentComplete;
};
static_assert(sizeof(UiaAsyncContentLoadedEventArgs_) == 24, "UiaAsyncContentLoadedEventArgs size");
static_assert(offsetof(UiaAsyncContentLoadedEventArgs_, percentComplete) == 16, "UiaAsyncContentLoadedEventArgs.percentComplete");

struct UiaNotificationEventArgs_ {
    int Type;
    int EventId;
    int NotificationKind;
    int NotificationProcessing;
    BSTR DisplayString;
    BSTR ActivityId;
};

struct UiaFindParams_ {
    int MaxDepth;
    BOOL FindFirst;
    BOOL ExcludeRoot;
    UiaCondition_ *pFindCondition;
};
static_assert(sizeof(UiaFindParams_) == (TT_64 ? 24 : 16), "UiaFindParams size");
static_assert(offsetof(UiaFindParams_, pFindCondition) == (TT_64 ? 16 : 12), "UiaFindParams.pFindCondition");

typedef SAFEARRAY *(WINAPI *UiaProviderCallback_)(HWND hwnd, int providerType);
typedef void (WINAPI *UiaEventCallback_)(UiaEventArgs_ *pArgs, SAFEARRAY *pRequestedData, BSTR pTreeStructure);

/* ---- IIDs & CLSIDs ---- */
TT_GUID(IID_IRawElementProviderSimple_,       0xd6dd68d1, 0x86fd, 0x4332, 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c);
TT_GUID(IID_IRawElementProviderFragment_,     0xf7063da8, 0x8359, 0x439c, 0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87);
TT_GUID(IID_IRawElementProviderFragmentRoot_, 0x620ce2a5, 0xab8f, 0x40a9, 0x86, 0xcb, 0xde, 0x3c, 0x75, 0x59, 0x9b, 0x58);
TT_GUID(IID_IRawElementProviderHwndOverride_, 0x1d5df27c, 0x8947, 0x4425, 0xb8, 0xd9, 0x79, 0x78, 0x7b, 0xb4, 0x60, 0xb8);
TT_GUID(IID_IRawElementProviderAdviseEvents_, 0xa407b27b, 0x0f6d, 0x4427, 0x92, 0x92, 0x47, 0x3c, 0x7b, 0xf9, 0x32, 0x58);
TT_GUID(IID_ILegacyIAccessibleProvider_,      0xe44c3566, 0x915d, 0x4070, 0x99, 0xc6, 0x04, 0x7b, 0xff, 0x5a, 0x08, 0xf5);
TT_GUID(IID_IProxyProviderWinEventSink_,      0x4fd82b78, 0xa43e, 0x46ac, 0x98, 0x03, 0x0a, 0x69, 0x69, 0xc7, 0xc1, 0x83);
TT_GUID(IID_IProxyProviderWinEventHandler_,   0x89592ad4, 0xf4e0, 0x43d5, 0xa3, 0xb6, 0xba, 0xd7, 0xe1, 0x11, 0xb4, 0x35);
TT_GUID(IID_IAccessible_,                     0x618736e0, 0x3c3d, 0x11cf, 0x81, 0x0c, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71);
TT_GUID(IID_IOleWindow_,                      0x00000114, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

TT_GUID(CLSID_CUIAutomation_,                 0xff48dba4, 0x60ef, 0x4201, 0xaa, 0x87, 0x54, 0x10, 0x3e, 0xef, 0x59, 0x4e);
TT_GUID(CLSID_CUIAutomation8_,                0xe22ad333, 0xb25f, 0x460c, 0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9);

TT_GUID(IID_IUIAutomation_,                   0x30cbe57d, 0xd9d0, 0x452a, 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee);
TT_GUID(IID_IUIAutomation2_,                  0x34723aff, 0x0c9d, 0x49d0, 0x98, 0x96, 0x7a, 0xb5, 0x2d, 0xf8, 0xcd, 0x8a);
TT_GUID(IID_IUIAutomationElement_,            0xd22108aa, 0x8ac5, 0x49a5, 0x83, 0x7b, 0x37, 0xbb, 0xb3, 0xd7, 0x59, 0x1e);
TT_GUID(IID_IUIAutomationElement2_,           0x6749c683, 0xf70d, 0x4487, 0xa6, 0x98, 0x5f, 0x79, 0xd5, 0x52, 0x90, 0xd6);
TT_GUID(IID_IUIAutomationElementArray_,       0x14314595, 0xb4bc, 0x4055, 0x95, 0xf2, 0x58, 0xf2, 0xe4, 0x2c, 0x98, 0x55);
TT_GUID(IID_IUIAutomationCondition_,          0x352ffba8, 0x0973, 0x437c, 0xa6, 0x1f, 0xf6, 0x4c, 0xaf, 0xd8, 0x1d, 0xf9);
TT_GUID(IID_IUIAutomationBoolCondition_,      0x1b4e1f2e, 0x75eb, 0x4d0b, 0x89, 0x52, 0x5a, 0x69, 0x98, 0x8e, 0x23, 0x07);
TT_GUID(IID_IUIAutomationPropertyCondition_,  0x99ebf2cb, 0x5578, 0x4267, 0x9a, 0xd4, 0xaf, 0xd6, 0xea, 0x77, 0xe9, 0x4b);
TT_GUID(IID_IUIAutomationAndCondition_,       0xa7d0af36, 0xb912, 0x45fe, 0x98, 0x55, 0x09, 0x1d, 0xdc, 0x17, 0x4a, 0xec);
TT_GUID(IID_IUIAutomationOrCondition_,        0x8753f032, 0x3db1, 0x47b5, 0xa1, 0xfc, 0x6e, 0x34, 0xa2, 0x66, 0xc7, 0x12);
TT_GUID(IID_IUIAutomationNotCondition_,       0xf528b657, 0x847b, 0x498c, 0x88, 0x96, 0xd5, 0x2b, 0x56, 0x54, 0x07, 0xa1);
TT_GUID(IID_IUIAutomationCacheRequest_,       0xb32a92b5, 0xbc25, 0x4078, 0x9c, 0x08, 0xd7, 0xee, 0x95, 0xc4, 0x8e, 0x03);
TT_GUID(IID_IUIAutomationTreeWalker_,         0x4042c624, 0x389c, 0x4afc, 0xa6, 0x30, 0x9d, 0xf8, 0x54, 0xa5, 0x41, 0xfc);

/* ---- Provider COM interfaces (external linkage) ---- */

struct IRawElementProviderSimple_ : IUnknown {
    virtual HRESULT WINAPI get_ProviderOptions(int *pRetVal) = 0;
    virtual HRESULT WINAPI GetPatternProvider(int patternId, IUnknown **pRetVal) = 0;
    virtual HRESULT WINAPI GetPropertyValue(int propertyId, VARIANT *pRetVal) = 0;
    virtual HRESULT WINAPI get_HostRawElementProvider(IRawElementProviderSimple_ **pRetVal) = 0;
};

struct IRawElementProviderFragment_;
struct IRawElementProviderFragmentRoot_ : IUnknown {
    virtual HRESULT WINAPI ElementProviderFromPoint(double x, double y, IRawElementProviderFragment_ **pRetVal) = 0;
    virtual HRESULT WINAPI GetFocus(IRawElementProviderFragment_ **pRetVal) = 0;
};

struct IRawElementProviderFragment_ : IUnknown {
    virtual HRESULT WINAPI Navigate(int direction, IRawElementProviderFragment_ **pRetVal) = 0;
    virtual HRESULT WINAPI GetRuntimeId(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI get_BoundingRectangle(UiaRect_ *pRetVal) = 0;
    virtual HRESULT WINAPI GetEmbeddedFragmentRoots(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI SetFocus() = 0;
    virtual HRESULT WINAPI get_FragmentRoot(IRawElementProviderFragmentRoot_ **pRetVal) = 0;
};

struct IRawElementProviderAdviseEvents_ : IUnknown {
    virtual HRESULT WINAPI AdviseEventAdded(int eventId, SAFEARRAY *propertyIDs) = 0;
    virtual HRESULT WINAPI AdviseEventRemoved(int eventId, SAFEARRAY *propertyIDs) = 0;
};

struct IAccessible_uia_;
struct ILegacyIAccessibleProvider_ : IUnknown {
    virtual HRESULT WINAPI Select(LONG flagsSelect) = 0;
    virtual HRESULT WINAPI DoDefaultAction() = 0;
    virtual HRESULT WINAPI SetValue(const WCHAR *szValue) = 0;
    virtual HRESULT WINAPI GetIAccessible(IAccessible_uia_ **ppAccessible) = 0;
    virtual HRESULT WINAPI get_ChildId(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_Name(BSTR *pszName) = 0;
    virtual HRESULT WINAPI get_Value(BSTR *pszValue) = 0;
    virtual HRESULT WINAPI get_Description(BSTR *pszDescription) = 0;
    virtual HRESULT WINAPI get_Role(DWORD *pdwRole) = 0;
    virtual HRESULT WINAPI get_State(DWORD *pdwState) = 0;
    virtual HRESULT WINAPI get_Help(BSTR *pszHelp) = 0;
    virtual HRESULT WINAPI get_KeyboardShortcut(BSTR *pszKeyboardShortcut) = 0;
    virtual HRESULT WINAPI GetSelection(SAFEARRAY **pvarSelectedChildren) = 0;
    virtual HRESULT WINAPI get_DefaultAction(BSTR *pszDefaultAction) = 0;
};

struct IProxyProviderWinEventSink_ : IUnknown {
    virtual HRESULT WINAPI AddAutomationPropertyChangedEvent(IRawElementProviderSimple_ *pProvider, int id, VARIANT newValue) = 0;
    virtual HRESULT WINAPI AddAutomationEvent(IRawElementProviderSimple_ *pProvider, int id) = 0;
    virtual HRESULT WINAPI AddStructureChangedEvent(IRawElementProviderSimple_ *pProvider, int structureChangeType, SAFEARRAY *runtimeId) = 0;
};

struct IProxyProviderWinEventHandler_ : IUnknown {
    virtual HRESULT WINAPI RespondToWinEvent(DWORD idWinEvent, HWND hwnd, LONG idObject, LONG idChild, IProxyProviderWinEventSink_ *pSink) = 0;
};

struct IOleWindow_uia_ : IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
};

struct IAccessible_uia_ : IDispatch {
    virtual HRESULT WINAPI get_accParent(IDispatch **ppdispParent) = 0;
    virtual HRESULT WINAPI get_accChildCount(LONG *pcountChildren) = 0;
    virtual HRESULT WINAPI get_accChild(VARIANT varChild, IDispatch **ppdispChild) = 0;
    virtual HRESULT WINAPI get_accName(VARIANT varChild, BSTR *pszName) = 0;
    virtual HRESULT WINAPI get_accValue(VARIANT varChild, BSTR *pszValue) = 0;
    virtual HRESULT WINAPI get_accDescription(VARIANT varChild, BSTR *pszDescription) = 0;
    virtual HRESULT WINAPI get_accRole(VARIANT varChild, VARIANT *pvarRole) = 0;
    virtual HRESULT WINAPI get_accState(VARIANT varChild, VARIANT *pvarState) = 0;
    virtual HRESULT WINAPI get_accHelp(VARIANT varChild, BSTR *pszHelp) = 0;
    virtual HRESULT WINAPI get_accHelpTopic(BSTR *pszHelpFile, VARIANT varChild, LONG *pidTopic) = 0;
    virtual HRESULT WINAPI get_accKeyboardShortcut(VARIANT varChild, BSTR *pszKeyboardShortcut) = 0;
    virtual HRESULT WINAPI get_accFocus(VARIANT *pvarChild) = 0;
    virtual HRESULT WINAPI get_accSelection(VARIANT *pvarChildren) = 0;
    virtual HRESULT WINAPI get_accDefaultAction(VARIANT varChild, BSTR *pszDefaultAction) = 0;
    virtual HRESULT WINAPI accSelect(LONG flagsSelect, VARIANT varChild) = 0;
    virtual HRESULT WINAPI accLocation(LONG *pxLeft, LONG *pyTop, LONG *pcxWidth, LONG *pcyHeight, VARIANT varChild) = 0;
    virtual HRESULT WINAPI accNavigate(LONG navDir, VARIANT varStart, VARIANT *pvarEndUpAt) = 0;
    virtual HRESULT WINAPI accHitTest(LONG xLeft, LONG yTop, VARIANT *pvarChild) = 0;
    virtual HRESULT WINAPI accDoDefaultAction(VARIANT varChild) = 0;
    virtual HRESULT WINAPI put_accName(VARIANT varChild, BSTR szName) = 0;
    virtual HRESULT WINAPI put_accValue(VARIANT varChild, BSTR szValue) = 0;
};

/* ---- Client COM interfaces (external linkage, exact uiautomationclient.h vtable order) ---- */

struct IUIAutomationCondition_ : IUnknown {};
struct IUIAutomationBoolCondition_ : IUIAutomationCondition_ {
    virtual HRESULT WINAPI get_BooleanValue(BOOL *boolVal) = 0;
};
struct IUIAutomationPropertyCondition_ : IUIAutomationCondition_ {
    virtual HRESULT WINAPI get_PropertyId(int *propertyId) = 0;
    virtual HRESULT WINAPI get_PropertyValue(VARIANT *propertyValue) = 0;
    virtual HRESULT WINAPI get_PropertyConditionFlags(int *flags) = 0;
};
struct IUIAutomationAndCondition_ : IUIAutomationCondition_ {
    virtual HRESULT WINAPI get_ChildCount(int *childCount) = 0;
    virtual HRESULT WINAPI GetChildrenAsNativeArray(IUIAutomationCondition_ ***childArray, int *childArrayCount) = 0;
    virtual HRESULT WINAPI GetChildren(SAFEARRAY **childArray) = 0;
};
struct IUIAutomationOrCondition_ : IUIAutomationCondition_ {
    virtual HRESULT WINAPI get_ChildCount(int *childCount) = 0;
    virtual HRESULT WINAPI GetChildrenAsNativeArray(IUIAutomationCondition_ ***childArray, int *childArrayCount) = 0;
    virtual HRESULT WINAPI GetChildren(SAFEARRAY **childArray) = 0;
};
struct IUIAutomationNotCondition_ : IUIAutomationCondition_ {
    virtual HRESULT WINAPI GetChild(IUIAutomationCondition_ **condition) = 0;
};

struct IUIAutomationCacheRequest_ : IUnknown {
    virtual HRESULT WINAPI AddProperty(int propertyId) = 0;
    virtual HRESULT WINAPI AddPattern(int patternId) = 0;
    virtual HRESULT WINAPI Clone(IUIAutomationCacheRequest_ **clonedRequest) = 0;
    virtual HRESULT WINAPI get_TreeScope(int *scope) = 0;
    virtual HRESULT WINAPI put_TreeScope(int scope) = 0;
    virtual HRESULT WINAPI get_TreeFilter(IUIAutomationCondition_ **filter) = 0;
    virtual HRESULT WINAPI put_TreeFilter(IUIAutomationCondition_ *filter) = 0;
    virtual HRESULT WINAPI get_AutomationElementMode(int *mode) = 0;
    virtual HRESULT WINAPI put_AutomationElementMode(int mode) = 0;
};

struct IUIAutomationElement_;
struct IUIAutomationElementArray_ : IUnknown {
    virtual HRESULT WINAPI get_Length(int *length) = 0;
    virtual HRESULT WINAPI GetElement(int index, IUIAutomationElement_ **element) = 0;
};

struct IUIAutomationTreeWalker_ : IUnknown {
    virtual HRESULT WINAPI GetParentElement(IUIAutomationElement_ *element, IUIAutomationElement_ **parent) = 0;
    virtual HRESULT WINAPI GetFirstChildElement(IUIAutomationElement_ *element, IUIAutomationElement_ **first) = 0;
    virtual HRESULT WINAPI GetLastChildElement(IUIAutomationElement_ *element, IUIAutomationElement_ **last) = 0;
    virtual HRESULT WINAPI GetNextSiblingElement(IUIAutomationElement_ *element, IUIAutomationElement_ **next) = 0;
    virtual HRESULT WINAPI GetPreviousSiblingElement(IUIAutomationElement_ *element, IUIAutomationElement_ **previous) = 0;
    virtual HRESULT WINAPI NormalizeElement(IUIAutomationElement_ *element, IUIAutomationElement_ **normalized) = 0;
    virtual HRESULT WINAPI GetParentElementBuildCache(IUIAutomationElement_ *element, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **parent) = 0;
    virtual HRESULT WINAPI GetFirstChildElementBuildCache(IUIAutomationElement_ *element, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **first) = 0;
    virtual HRESULT WINAPI GetLastChildElementBuildCache(IUIAutomationElement_ *element, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **last) = 0;
    virtual HRESULT WINAPI GetNextSiblingElementBuildCache(IUIAutomationElement_ *element, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **next) = 0;
    virtual HRESULT WINAPI GetPreviousSiblingElementBuildCache(IUIAutomationElement_ *element, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **previous) = 0;
    virtual HRESULT WINAPI NormalizeElementBuildCache(IUIAutomationElement_ *element, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **normalized) = 0;
    virtual HRESULT WINAPI get_Condition(IUIAutomationCondition_ **condition) = 0;
};

struct IUIAutomationEventHandler_ : IUnknown {
    virtual HRESULT WINAPI HandleAutomationEvent(IUIAutomationElement_ *sender, int eventId) = 0;
};
struct IUIAutomationPropertyChangedEventHandler_ : IUnknown {
    virtual HRESULT WINAPI HandlePropertyChangedEvent(IUIAutomationElement_ *sender, int propertyId, VARIANT newValue) = 0;
};
struct IUIAutomationStructureChangedEventHandler_ : IUnknown {
    virtual HRESULT WINAPI HandleStructureChangedEvent(IUIAutomationElement_ *sender, int changeType, SAFEARRAY *runtimeId) = 0;
};
struct IUIAutomationFocusChangedEventHandler_ : IUnknown {
    virtual HRESULT WINAPI HandleFocusChangedEvent(IUIAutomationElement_ *sender) = 0;
};

struct IUIAutomationElement_ : IUnknown {
    virtual HRESULT WINAPI SetFocus() = 0;
    virtual HRESULT WINAPI GetRuntimeId(SAFEARRAY **runtimeId) = 0;
    virtual HRESULT WINAPI FindFirst(int scope, IUIAutomationCondition_ *condition, IUIAutomationElement_ **found) = 0;
    virtual HRESULT WINAPI FindAll(int scope, IUIAutomationCondition_ *condition, IUIAutomationElementArray_ **found) = 0;
    virtual HRESULT WINAPI FindFirstBuildCache(int scope, IUIAutomationCondition_ *condition, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **found) = 0;
    virtual HRESULT WINAPI FindAllBuildCache(int scope, IUIAutomationCondition_ *condition, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElementArray_ **found) = 0;
    virtual HRESULT WINAPI BuildUpdatedCache(IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **updatedElement) = 0;
    virtual HRESULT WINAPI GetCurrentPropertyValue(int propertyId, VARIANT *retVal) = 0;
    virtual HRESULT WINAPI GetCurrentPropertyValueEx(int propertyId, BOOL ignoreDefaultValue, VARIANT *retVal) = 0;
    virtual HRESULT WINAPI GetCachedPropertyValue(int propertyId, VARIANT *retVal) = 0;
    virtual HRESULT WINAPI GetCachedPropertyValueEx(int propertyId, BOOL ignoreDefaultValue, VARIANT *retVal) = 0;
    virtual HRESULT WINAPI GetCurrentPatternAs(int patternId, const GUID &riid, void **patternObject) = 0;
    virtual HRESULT WINAPI GetCachedPatternAs(int patternId, const GUID &riid, void **patternObject) = 0;
    virtual HRESULT WINAPI GetCurrentPattern(int patternId, IUnknown **patternObject) = 0;
    virtual HRESULT WINAPI GetCachedPattern(int patternId, IUnknown **patternObject) = 0;
    virtual HRESULT WINAPI GetCachedParent(IUIAutomationElement_ **parent) = 0;
    virtual HRESULT WINAPI GetCachedChildren(IUIAutomationElementArray_ **children) = 0;
    virtual HRESULT WINAPI get_CurrentProcessId(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentControlType(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentLocalizedControlType(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAcceleratorKey(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAccessKey(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentHasKeyboardFocus(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsKeyboardFocusable(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsEnabled(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAutomationId(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentClassName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentHelpText(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentCulture(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsControlElement(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsContentElement(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsPassword(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentNativeWindowHandle(void **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentItemType(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsOffscreen(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentOrientation(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentFrameworkId(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsRequiredForForm(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentItemStatus(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentBoundingRectangle(RECT *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentLabeledBy(IUIAutomationElement_ **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAriaRole(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAriaProperties(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsDataValidForForm(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentControllerFor(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentDescribedBy(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentFlowsTo(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentProviderDescription(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedProcessId(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedControlType(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedLocalizedControlType(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedAcceleratorKey(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedAccessKey(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedHasKeyboardFocus(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsKeyboardFocusable(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsEnabled(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedAutomationId(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedClassName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedHelpText(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedCulture(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsControlElement(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsContentElement(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsPassword(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedNativeWindowHandle(void **retVal) = 0;
    virtual HRESULT WINAPI get_CachedItemType(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsOffscreen(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedOrientation(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedFrameworkId(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsRequiredForForm(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedItemStatus(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedBoundingRectangle(RECT *retVal) = 0;
    virtual HRESULT WINAPI get_CachedLabeledBy(IUIAutomationElement_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedAriaRole(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedAriaProperties(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsDataValidForForm(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedControllerFor(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedDescribedBy(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedFlowsTo(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedProviderDescription(BSTR *retVal) = 0;
    virtual HRESULT WINAPI GetClickablePoint(POINT *clickable, BOOL *gotClickable) = 0;
};

struct IUIAutomationElement2_ : IUIAutomationElement_ {
    virtual HRESULT WINAPI get_CurrentOptimizeForVisualContent(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedOptimizeForVisualContent(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentLiveSetting(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedLiveSetting(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentFlowsFrom(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedFlowsFrom(IUIAutomationElementArray_ **retVal) = 0;
};

struct IUIAutomation_ : IUnknown {
    virtual HRESULT WINAPI CompareElements(IUIAutomationElement_ *el1, IUIAutomationElement_ *el2, BOOL *areSame) = 0;
    virtual HRESULT WINAPI CompareRuntimeIds(SAFEARRAY *runtimeId1, SAFEARRAY *runtimeId2, BOOL *areSame) = 0;
    virtual HRESULT WINAPI GetRootElement(IUIAutomationElement_ **root) = 0;
    virtual HRESULT WINAPI ElementFromHandle(void *hwnd, IUIAutomationElement_ **element) = 0;
    virtual HRESULT WINAPI ElementFromPoint(POINT pt, IUIAutomationElement_ **element) = 0;
    virtual HRESULT WINAPI GetFocusedElement(IUIAutomationElement_ **element) = 0;
    virtual HRESULT WINAPI GetRootElementBuildCache(IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **root) = 0;
    virtual HRESULT WINAPI ElementFromHandleBuildCache(void *hwnd, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **element) = 0;
    virtual HRESULT WINAPI ElementFromPointBuildCache(POINT pt, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **element) = 0;
    virtual HRESULT WINAPI GetFocusedElementBuildCache(IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **element) = 0;
    virtual HRESULT WINAPI CreateTreeWalker(IUIAutomationCondition_ *pCondition, IUIAutomationTreeWalker_ **walker) = 0;
    virtual HRESULT WINAPI get_ControlViewWalker(IUIAutomationTreeWalker_ **walker) = 0;
    virtual HRESULT WINAPI get_ContentViewWalker(IUIAutomationTreeWalker_ **walker) = 0;
    virtual HRESULT WINAPI get_RawViewWalker(IUIAutomationTreeWalker_ **walker) = 0;
    virtual HRESULT WINAPI get_RawViewCondition(IUIAutomationCondition_ **condition) = 0;
    virtual HRESULT WINAPI get_ControlViewCondition(IUIAutomationCondition_ **condition) = 0;
    virtual HRESULT WINAPI get_ContentViewCondition(IUIAutomationCondition_ **condition) = 0;
    virtual HRESULT WINAPI CreateCacheRequest(IUIAutomationCacheRequest_ **cacheRequest) = 0;
    virtual HRESULT WINAPI CreateTrueCondition(IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreateFalseCondition(IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreatePropertyCondition(int propertyId, VARIANT value, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreatePropertyConditionEx(int propertyId, VARIANT value, int flags, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreateAndCondition(IUIAutomationCondition_ *condition1, IUIAutomationCondition_ *condition2, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreateAndConditionFromArray(SAFEARRAY *conditions, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreateAndConditionFromNativeArray(IUIAutomationCondition_ **conditions, int conditionCount, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreateOrCondition(IUIAutomationCondition_ *condition1, IUIAutomationCondition_ *condition2, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreateOrConditionFromArray(SAFEARRAY *conditions, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreateOrConditionFromNativeArray(IUIAutomationCondition_ **conditions, int conditionCount, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI CreateNotCondition(IUIAutomationCondition_ *condition, IUIAutomationCondition_ **newCondition) = 0;
    virtual HRESULT WINAPI AddAutomationEventHandler(int eventId, IUIAutomationElement_ *element, int scope, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI RemoveAutomationEventHandler(int eventId, IUIAutomationElement_ *element, IUIAutomationEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI AddPropertyChangedEventHandlerNativeArray(IUIAutomationElement_ *element, int scope, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationPropertyChangedEventHandler_ *handler, int *propertyArray, int propertyCount) = 0;
    virtual HRESULT WINAPI AddPropertyChangedEventHandler(IUIAutomationElement_ *element, int scope, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationPropertyChangedEventHandler_ *handler, SAFEARRAY *propertyArray) = 0;
    virtual HRESULT WINAPI RemovePropertyChangedEventHandler(IUIAutomationElement_ *element, IUIAutomationPropertyChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI AddStructureChangedEventHandler(IUIAutomationElement_ *element, int scope, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationStructureChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI RemoveStructureChangedEventHandler(IUIAutomationElement_ *element, IUIAutomationStructureChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI AddFocusChangedEventHandler(IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationFocusChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI RemoveFocusChangedEventHandler(IUIAutomationFocusChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI RemoveAllEventHandlers() = 0;
    virtual HRESULT WINAPI IntNativeArrayToSafeArray(int *array, int arrayCount, SAFEARRAY **safeArray) = 0;
    virtual HRESULT WINAPI IntSafeArrayToNativeArray(SAFEARRAY *intArray, int **array, int *arrayCount) = 0;
    virtual HRESULT WINAPI RectToVariant(RECT rc, VARIANT *var) = 0;
    virtual HRESULT WINAPI VariantToRect(VARIANT var, RECT *rc) = 0;
    virtual HRESULT WINAPI SafeArrayToRectNativeArray(SAFEARRAY *rects, RECT **rectArray, int *rectArrayCount) = 0;
    virtual HRESULT WINAPI CreateProxyFactoryEntry(IUnknown *factory, IUnknown **factoryEntry) = 0;
    virtual HRESULT WINAPI get_ProxyFactoryMapping(IUnknown **factoryMapping) = 0;
    virtual HRESULT WINAPI GetPropertyProgrammaticName(int property, BSTR *name) = 0;
    virtual HRESULT WINAPI GetPatternProgrammaticName(int pattern, BSTR *name) = 0;
    virtual HRESULT WINAPI PollForPotentialSupportedPatterns(IUIAutomationElement_ *pElement, SAFEARRAY **patternIds, SAFEARRAY **patternNames) = 0;
    virtual HRESULT WINAPI PollForPotentialSupportedProperties(IUIAutomationElement_ *pElement, SAFEARRAY **propertyIds, SAFEARRAY **propertyNames) = 0;
    virtual HRESULT WINAPI CheckNotSupported(VARIANT value, BOOL *isNotSupported) = 0;
    virtual HRESULT WINAPI get_ReservedNotSupportedValue(IUnknown **notSupportedValue) = 0;
    virtual HRESULT WINAPI get_ReservedMixedAttributeValue(IUnknown **mixedAttributeValue) = 0;
    virtual HRESULT WINAPI ElementFromIAccessible(IAccessible_uia_ *accessible, int childId, IUIAutomationElement_ **element) = 0;
    virtual HRESULT WINAPI ElementFromIAccessibleBuildCache(IAccessible_uia_ *accessible, int childId, IUIAutomationCacheRequest_ *cacheRequest, IUIAutomationElement_ **element) = 0;
};

struct IUIAutomation2_ : IUIAutomation_ {
    virtual HRESULT WINAPI get_AutoSetFocus(BOOL *autoSetFocus) = 0;
    virtual HRESULT WINAPI put_AutoSetFocus(BOOL autoSetFocus) = 0;
    virtual HRESULT WINAPI get_ConnectionTimeout(DWORD *timeout) = 0;
    virtual HRESULT WINAPI put_ConnectionTimeout(DWORD timeout) = 0;
    virtual HRESULT WINAPI get_TransactionTimeout(DWORD *timeout) = 0;
    virtual HRESULT WINAPI put_TransactionTimeout(DWORD timeout) = 0;
};

#include "uia_com_ifaces.inc"

static IUIAutomationTextRange_ *make_com_text_range(ITextRangeProvider_ *p, bool is_v8);
static HRESULT wrap_pattern_provider(int pid, IUnknown *prov_pat, bool is_v8, IUnknown **out);

struct IClassFactory_uia_ : IUnknown {
    virtual HRESULT WINAPI CreateInstance(IUnknown *pUnkOuter, const GUID &riid, void **ppvObject) = 0;
    virtual HRESULT WINAPI LockServer(BOOL fLock) = 0;
};

} // namespace tt_uia

using namespace tt_uia;

/* Forward declarations of C API implementations */
static WINAPI HRESULT tt_UiaHostProviderFromHwnd(HWND hwnd, IRawElementProviderSimple_ **elprov);
static WINAPI HRESULT tt_UiaProviderFromIAccessible(IAccessible_uia_ *acc, LONG child_id, DWORD flags, IRawElementProviderSimple_ **elprov);
static WINAPI HRESULT tt_UiaNodeFromProvider(IRawElementProviderSimple_ *elprov, void **huianode);
static WINAPI HRESULT tt_UiaNodeFromHandle(HWND hwnd, void **huianode);
static WINAPI HRESULT tt_UiaGetRootNode(void **huianode);
static WINAPI BOOL    tt_UiaNodeRelease(void *huianode);
static WINAPI HRESULT tt_UiaGetPropertyValue(void *huianode, int prop_id, VARIANT *out_val);
static WINAPI HRESULT tt_UiaGetRuntimeId(void *huianode, SAFEARRAY **runtime_id);
static WINAPI HRESULT tt_UiaHUiaNodeFromVariant(VARIANT *in_val, void **huianode);
static WINAPI HRESULT tt_UiaGetUpdatedCache(void *huianode, UiaCacheRequest_ *cache_req, int normalize_state, UiaCondition_ *normalize_cond, SAFEARRAY **out_req, BSTR *tree_struct);
static WINAPI HRESULT tt_UiaNavigate(void *huianode, int dir, UiaCondition_ *nav_condition, UiaCacheRequest_ *cache_req, SAFEARRAY **out_req, BSTR *tree_struct);
static WINAPI HRESULT tt_UiaFind(void *huianode, UiaFindParams_ *find_params, UiaCacheRequest_ *cache_req, SAFEARRAY **out_req, SAFEARRAY **out_offsets, SAFEARRAY **out_tree_structs);
static WINAPI HRESULT tt_UiaAddEvent(void *huianode, int event_id, UiaEventCallback_ callback, int scope, int *prop_ids, int prop_ids_count, UiaCacheRequest_ *cache_req, void **huiaevent);
static WINAPI HRESULT tt_UiaRemoveEvent(void *huiaevent);
static WINAPI HRESULT tt_UiaGetReservedMixedAttributeValue(void **out);
static WINAPI HRESULT tt_UiaGetReservedNotSupportedValue(void **out);

namespace {

/* ---- Extra GUIDs missing from generated uia_ids.h ---- */
const tt_uia_id uia_extra_property_ids[] = {
    { { 0x5196b33b, 0x380a, 0x4982, { 0x95, 0xe1, 0x91, 0xf3, 0xef, 0x60, 0xe0, 0x24 } }, 30020 }, /* NewNativeWindowHandle */
    { { 0x9d912252, 0xb97f, 0x4ecc, { 0x85, 0x10, 0xea, 0x0e, 0x33, 0x42, 0x7c, 0x72 } }, 30068 }, /* GridItem_Parent */
};
const tt_uia_id uia_extra_pattern_ids[] = {
    { { 0x498479a2, 0x5b22, 0x448d, { 0xb6, 0xe4, 0x64, 0x74, 0x90, 0x86, 0x06, 0x98 } }, 10024 }, /* Text_Pattern2 */
    { { 0x8afcfd07, 0xa369, 0x44de, { 0x98, 0x8b, 0x2f, 0x7f, 0xf4, 0x9f, 0xb8, 0xa8 } }, 10028 }, /* Transform_Pattern2 */
};
/* Official Windows SDK UIAutomationCoreApi.h Text_*_Attribute_GUID values */
const tt_uia_id uia_extra_textattr_ids[] = {
    { { 0x628209f0, 0x7c9a, 0x4d57, { 0xbe, 0x64, 0x1f, 0x18, 0x36, 0x57, 0x1f, 0xf5 } }, 40000 }, /* AnimationStyle */
    { { 0xfdc49a07, 0x583d, 0x4f17, { 0xad, 0x27, 0x77, 0xfc, 0x83, 0x2a, 0x3c, 0x0b } }, 40001 }, /* BackgroundColor */
    { { 0x64e63ba8, 0xf2e5, 0x476e, { 0xa4, 0x77, 0x17, 0x34, 0xfe, 0xaa, 0xf7, 0x26 } }, 40005 }, /* FontName */
    { { 0xdc5eeeff, 0x0506, 0x4673, { 0x93, 0xf2, 0x37, 0x7e, 0x4a, 0x8e, 0x01, 0xf1 } }, 40006 }, /* FontSize */
    { { 0x6fc02359, 0xb316, 0x4f5f, { 0xb4, 0x01, 0xf1, 0xce, 0x55, 0x74, 0x18, 0x53 } }, 40007 }, /* FontWeight */
    { { 0x72d1c95d, 0x5e60, 0x471a, { 0x96, 0xb1, 0x6c, 0x1b, 0x3b, 0x77, 0xa4, 0x36 } }, 40008 }, /* ForegroundColor */
    { { 0xfce12a56, 0x1336, 0x4a34, { 0x96, 0x63, 0x1b, 0xab, 0x47, 0x23, 0x93, 0x20 } }, 40014 }, /* IsItalic */
};

/* ---- Cached Win32 / oleaut32 lookup helpers ---- */

/* Helper to create a BSTR from a UTF-16 string literal (char16_t -> WCHAR) */
BSTR bstr_lit(const char16_t *s)
{
    return tt_SysAllocString(reinterpret_cast<const WCHAR *>(s));
}
inline const WCHAR *wlit(const char16_t *s) { return reinterpret_cast<const WCHAR *>(s); }

static DWORD uia_current_pid()
{
    typedef DWORD (WINAPI *gcp_t)();
    static void *s_;
    auto fn = (gcp_t)tt_cached_builtin(&s_, "kernel32", "GetCurrentProcessId");
    return fn ? fn() : tt_win_id(getpid());
}

static BSTR format_provider_description(HWND hwnd, const WCHAR *raw_desc,
                                 const WCHAR *raw_nc = nullptr, const WCHAR *raw_hwnd = nullptr,
                                 bool nested_main = false, bool main_parent_link = false)
{
    auto clean_desc = [](const WCHAR *raw, const char16_t *fallback) -> std::u16string {
        std::u16string d;
        if (raw) {
            size_t len = 0;
            if (tt_peek_len(raw, &len) && len > 0) {
                tt::TryBuf tb;
                WCHAR chunk[1024];
                size_t off = 0;
                bool ok = true;
                while (off < len) {
                    size_t take = (len - off) < 1024 ? (len - off) : 1024;
                    if (!tt_peek_copy(chunk, raw + off, take * sizeof(WCHAR)) || !tb.append(chunk, take * sizeof(WCHAR))) {
                        ok = false; break;
                    }
                    off += take;
                }
                if (ok) d.assign(reinterpret_cast<const char16_t *>(tb.data()), len);
            }
        }
        return d.empty() ? std::u16string(fallback) : d;
    };
    std::u16string desc = clean_desc(raw_desc, u"Provider");
    if (desc.size() >= 5 && desc.compare(0, 5, u"[pid:") == 0) {
        if (!raw_nc && !raw_hwnd)
            return tt_alloc_bstr(desc);
        desc = u"Hwnd";
    }
    DWORD pid = 0;
    if (hwnd) {
        typedef DWORD (WINAPI *gwtp_t)(HWND, DWORD *);
        static void *s_gwtp;
        auto gwtp = (gwtp_t)tt_cached_builtin(&s_gwtp, "user32", "GetWindowThreadProcessId");
        if (gwtp) gwtp(hwnd, &pid);
    }
    if (!pid) pid = uia_current_pid();
    char prefix[96];
    snprintf(prefix, sizeof(prefix), "[pid:%u,providerId:0x%x ",
             (unsigned)pid, (unsigned)(uint32_t)(uintptr_t)hwnd);
    std::u16string pfx_u16;
    for (const char *p = prefix; *p; ++p) pfx_u16.push_back((char16_t)(unsigned char)*p);
    std::u16string out = pfx_u16;
    if (hwnd) {
        if (nested_main) {
            out += main_parent_link ? u"Main(parent link):Nested " : u"Main:Nested ";
            out += pfx_u16;
            out += u"Main(parent link):";
            out += desc;
            out += u" (unmanaged:titania)];Nonclient:";
            out += clean_desc(raw_nc, u"Nonclient");
            out += main_parent_link ? u" (unmanaged:titania);Hwnd:" : u" (unmanaged:titania);Hwnd(parent link):";
            out += clean_desc(raw_hwnd, u"Hwnd");
            out += u" (unmanaged:titania)]";
        } else {
            out += u"Main:";
            out += desc;
            out += u" (unmanaged:titania);Nonclient:";
            out += clean_desc(raw_nc, u"Nonclient");
            out += u" (unmanaged:titania);Hwnd(parent link):";
            out += clean_desc(raw_hwnd, u"Hwnd");
            out += u" (unmanaged:titania)]";
        }
    } else {
        out += u"Main(parent link):";
        out += desc;
        out += u" (unmanaged:titania)]";
    }
    return tt_alloc_bstr(out);
}

SAFEARRAY *sa_create(VARTYPE vt, UINT dims, const SAFEARRAYBOUND *bounds)
{
    typedef SAFEARRAY *(WINAPI *fn_t)(VARTYPE, UINT, const SAFEARRAYBOUND *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayCreate");
    return fn ? fn(vt, dims, bounds) : nullptr;
}
SAFEARRAY *sa_create_vec(VARTYPE vt, LONG lb, ULONG n)
{
    typedef SAFEARRAY *(WINAPI *fn_t)(VARTYPE, LONG, ULONG);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayCreateVector");
    return fn ? fn(vt, lb, n) : nullptr;
}
HRESULT sa_destroy(SAFEARRAY *psa)
{
    if (!psa) return S_OK;
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayDestroy");
    return fn ? fn(psa) : E_FAIL;
}
HRESULT sa_put_elem(SAFEARRAY *psa, LONG *idx, void *val)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY *, LONG *, void *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayPutElement");
    return fn ? fn(psa, idx, val) : E_FAIL;
}
HRESULT sa_get_elem(SAFEARRAY *psa, LONG *idx, void *val)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY *, LONG *, void *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayGetElement");
    return fn ? fn(psa, idx, val) : E_FAIL;
}
HRESULT sa_get_lbound(SAFEARRAY *psa, UINT dim, LONG *out)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY *, UINT, LONG *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayGetLBound");
    return fn ? fn(psa, dim, out) : E_FAIL;
}
HRESULT sa_get_ubound(SAFEARRAY *psa, UINT dim, LONG *out)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY *, UINT, LONG *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayGetUBound");
    return fn ? fn(psa, dim, out) : E_FAIL;
}
HRESULT sa_access(SAFEARRAY *psa, void **data)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY *, void **);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayAccessData");
    return fn ? fn(psa, data) : E_FAIL;
}
HRESULT sa_unaccess(SAFEARRAY *psa)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayUnaccessData");
    return fn ? fn(psa) : E_FAIL;
}
HRESULT sa_get_vartype(SAFEARRAY *psa, VARTYPE *vt)
{
    typedef HRESULT (WINAPI *fn_t)(SAFEARRAY *, VARTYPE *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "oleaut32", "SafeArrayGetVartype");
    return fn ? fn(psa, vt) : E_FAIL;
}

/* Guest-stack-local QI helper: avoids passing host .rodata IID_* to i386 non-LAA guest COM objects */
template <typename Out>
static inline HRESULT uia_qi_local(IUnknown *unk, const GUID &iid, Out **out)
{
    *out = nullptr;
    if (!unk || !tt_probe_com_slots(unk, {0})) return E_NOINTERFACE;
    GUID g = iid;
    void *res = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = unk->QueryInterface(g, &res); }
    *out = static_cast<Out *>(res);
    return hr;
}

/* Validate a 1-D guest SAFEARRAY before accessing pvData (checks dim, cbElements, VARTYPE/features, 64-bit bounds, overflow) */
bool sa_validate_1d(SAFEARRAY *sa, ULONG elem_size, VARTYPE req_vt, bool require_com_iface,
                    size_t /*max_elems_unused*/, size_t *out_count, size_t *out_bytes)
{
    if (out_count) *out_count = 0;
    if (out_bytes) *out_bytes = 0;
    if (!sa || !tt_mem_readable(sa, sizeof(SAFEARRAY))) return false;
    SAFEARRAY hdr = {};
    memcpy(&hdr, sa, sizeof hdr);
    if (hdr.cDims != 1 || hdr.cbElements != elem_size) return false;

    if (require_com_iface) {
        VARTYPE vt = VT_EMPTY;
        bool has_feat = (hdr.fFeatures & (FADF_UNKNOWN | FADF_DISPATCH)) != 0;
        bool has_vt = (sa_get_vartype(sa, &vt) == S_OK) && (vt == VT_UNKNOWN || vt == VT_DISPATCH);
        if (!has_feat && !has_vt) return false;
    } else if (req_vt != VT_EMPTY) {
        VARTYPE vt = VT_EMPTY;
        if (sa_get_vartype(sa, &vt) == S_OK && vt != VT_EMPTY) {
            bool match = (vt == req_vt);
            if (!match && req_vt == VT_I4 && (vt == VT_INT || vt == VT_UI4 || vt == VT_UINT)) match = true;
            if (!match) return false;
        }
        /* Reject COM/BSTR/VARIANT arrays when raw scalar storage is expected */
        if (hdr.fFeatures & (FADF_BSTR | FADF_UNKNOWN | FADF_DISPATCH | FADF_VARIANT | FADF_RECORD))
            return false;
    }

    LONG lb = 0, ub = -1;
    if (sa_get_lbound(sa, 1, &lb) < 0 || sa_get_ubound(sa, 1, &ub) < 0) return false;
    int64_t n64 = (int64_t)ub - (int64_t)lb + 1;
    if (n64 < 0 || (uint64_t)n64 > (uint64_t)SIZE_MAX) return false;
    size_t n = (size_t)n64;
    size_t bytes = 0;
    if (__builtin_mul_overflow(n, (size_t)elem_size, &bytes)) return false;
    if (out_count) *out_count = n;
    if (out_bytes) *out_bytes = bytes;
    return true;
}
static inline bool sa_validate_1d(SAFEARRAY *sa, ULONG elem_size, VARTYPE req_vt, bool require_com_iface,
                                  size_t *out_count, size_t *out_bytes)
{
    return sa_validate_1d(sa, elem_size, req_vt, require_com_iface, SIZE_MAX, out_count, out_bytes);
}

WINAPI HWND get_desktop_hwnd()
{
    typedef HWND (WINAPI *fn_t)(void);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "user32", "GetDesktopWindow");
    return fn ? fn() : nullptr;
}
bool is_valid_hwnd(HWND h)
{
    if (!h) return false;
    if (tt_window_get(h)) return true;
    return h == get_desktop_hwnd();
}
HWND get_focus_hwnd()
{
    return tt_user_focus_window();
}
HWND window_from_point(POINT pt)
{
    typedef HWND (WINAPI *fn_t)(POINT);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "user32", "WindowFromPoint");
    return fn ? fn(pt) : nullptr;
}
HWND get_parent_hwnd(HWND h)
{
    typedef HWND (WINAPI *fn_t)(HWND, UINT);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "user32", "GetAncestor");
    if (!fn) return nullptr;
    HWND p = fn(h, 1u /* GA_PARENT */);
    return (p && p != h) ? p : nullptr;
}
HWND get_window_rel(HWND h, UINT cmd)
{
    typedef HWND (WINAPI *fn_t)(HWND, UINT);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "user32", "GetWindow");
    return fn ? fn(h, cmd) : nullptr;
}
DWORD get_window_pid(HWND h)
{
    typedef DWORD (WINAPI *fn_t)(HWND, DWORD *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "user32", "GetWindowThreadProcessId");
    DWORD pid = 0;
    if (fn) fn(h, &pid);
    return pid;
}
BOOL get_window_rect(HWND h, RECT *rc)
{
    typedef BOOL (WINAPI *fn_t)(HWND, RECT *);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "user32", "GetWindowRect");
    return fn ? fn(h, rc) : FALSE;
}
BOOL is_window_enabled(HWND h)
{
    typedef BOOL (WINAPI *fn_t)(HWND);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "user32", "IsWindowEnabled");
    return fn ? fn(h) : TRUE;
}
BOOL is_window_visible(HWND h)
{
    typedef BOOL (WINAPI *fn_t)(HWND);
    static void *s_;
    auto fn = (fn_t)tt_cached_builtin(&s_, "user32", "IsWindowVisible");
    return fn ? fn(h) : FALSE;
}
BSTR get_window_text_bstr(HWND h)
{
    std::u16string s = tt::window_text(h);
    return tt_alloc_bstr(s);
}
BSTR get_class_name_bstr(HWND h)
{
    typedef int (WINAPI *cls_t)(HWND, WCHAR *, int);
    static void *s_;
    auto pCls = (cls_t)tt_cached_builtin(&s_, "user32", "GetClassNameW");
    WCHAR buf[256] = {};
    int got = pCls ? pCls(h, buf, 256) : 0;
    return tt_alloc_bstr(buf, (size_t)(got > 0 ? got : 0));
}
SAFEARRAY *make_int_safearray(const int *vals, size_t n)
{
    SAFEARRAY *sa = sa_create_vec(VT_I4, 0, (ULONG)n);
    if (!sa) return nullptr;
    if (n > 0) {
        int *data = nullptr;
        if (sa_access(sa, (void **)&data) == S_OK && data) {
            memcpy(data, vals, n * sizeof(int));
            sa_unaccess(sa);
        } else {
            sa_destroy(sa);
            return nullptr;
        }
    }
    return sa;
}
SAFEARRAY *make_rect_safearray(const RECT &rc)
{
    SAFEARRAY *sa = sa_create_vec(VT_R8, 0, 4);
    if (!sa) return nullptr;
    double *data = nullptr;
    if (sa_access(sa, (void **)&data) == S_OK && data) {
        data[0] = (double)rc.left;
        data[1] = (double)rc.top;
        data[2] = (double)(rc.right - rc.left);
        data[3] = (double)(rc.bottom - rc.top);
        sa_unaccess(sa);
    } else {
        sa_destroy(sa);
        return nullptr;
    }
    return sa;
}

/* ---- Reserved Sentinel Objects (singleton IUnknown + Free-Threaded IMarshal) ---- */

static const GUID IID_IMarshal_uia = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

struct UiaReserved final : tt::IUnknown {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(*piid))) return E_INVALIDARG;
        GUID id = *piid;
        if (id == IID_IUnknown) { *out = static_cast<tt::IUnknown *>(this); return S_OK; }
        if (id == IID_IMarshal_uia) {
            /* a fresh, not aggregated, free-threaded marshaler per query: Windows' IMarshal here counts its own
             * references, AddRef/Release 2/1/0 (Wine's uiautomation test_uia_reserved_value_ifaces, no todo_wine) */
            auto fn = (HRESULT (WINAPI *)(tt::IUnknown *, tt::IUnknown **))TT_CACHED_FN("ole32", "CoCreateFreeThreadedMarshaler");
            if (!fn) return E_NOINTERFACE;
            tt::IUnknown *ftm = nullptr;
            HRESULT hr = fn(nullptr, &ftm);
            if (hr < 0 || !ftm) return hr < 0 ? hr : E_NOINTERFACE;
            hr = ftm->QueryInterface(IID_IMarshal_uia, out);
            ftm->Release();
            return hr;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 1; }
    ULONG WINAPI Release() override { return 1; }
};
UiaReserved g_uia_mixed, g_uia_not_supported;

/* ---- Global Thread-Safe Registries ---- */

pthread_mutex_t g_uia_lock = PTHREAD_MUTEX_INITIALIZER;
LONG g_event_listener_count = 0;

static void uia_unwind_release(void *p) { if (p && !tt_unwind_ending) tt::com_release_safe(static_cast<tt::IUnknown *>(p)); }
static void uia_unwind_var(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *x = static_cast<VARIANT *>(p);
    VARIANT tmp = *x;
    tt_heap_free(x);
    tt_VariantClear(&tmp);
}
static void uia_unwind_sa_destroy(void *p) { if (p && !tt_unwind_ending) sa_destroy(static_cast<SAFEARRAY *>(p)); }

/* Host-side atomically refcounted wrapper around IRawElementProviderSimple_ so
 * g_uia_lock can safely clone/detach references with pure atomic ops (zero guest COM calls under lock). */
struct ProviderHolder {
    LONG refs = 1;
    IRawElementProviderSimple_ *prov = nullptr;
    static ProviderHolder *create(IRawElementProviderSimple_ *p)
    {
        bool held = p && tt::com_addref_safe(p);
        ProviderHolder *h = new (std::nothrow) ProviderHolder(held ? p : nullptr);
        if (!h && held) tt::com_release_safe(p);
        return h;
    }
    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
            IRawElementProviderSimple_ *p = prov;
            delete this;
            tt::com_release_safe(p);
        });
    }
private:
    explicit ProviderHolder(IRawElementProviderSimple_ *p) : prov(p) {}
};

static void uia_unwind_holder(void *p) { if (p && !tt_unwind_ending) static_cast<ProviderHolder *>(p)->release(); }

struct UiaLresNode {
    LRESULT tok;
    HWND hwnd;
    ProviderHolder *holder;
    UiaLresNode *next;
};
constexpr size_t kLresBuckets = 1024;
UiaLresNode *g_lres_buckets[kLresBuckets] = {};
uint32_t g_lres_next = 0x00100001u;
static inline size_t lres_bucket(LRESULT tok) { return ((size_t)(uintptr_t)tok) & (kLresBuckets - 1); }
static bool lres_contains_locked(LRESULT tok)
{
    for (UiaLresNode *n = g_lres_buckets[lres_bucket(tok)]; n; n = n->next)
        if (n->tok == tok) return true;
    return false;
}
static void lres_release_list(UiaLresNode *head)
{
    tt::UnwindUndo u(head, [](void *p) { if (p) lres_release_list(static_cast<UiaLresNode *>(p)); });
    while (head) {
        UiaLresNode *nx = head->next;
        ProviderHolder *h = head->holder;
        delete head;
        head = nx;
        u.held(head);
        if (h) h->release();
    }
    u.end();
}
static void uia_unwind_node(void *p) { if (p && !tt_unwind_ending) tt_UiaNodeRelease(p); }
static void drop_provider_holders(std::vector<ProviderHolder *> *v)
{
    for (size_t i = 0; i < v->size(); ++i) {
        ProviderHolder *h = (*v)[i];
        if (!h) continue;
        (*v)[i] = nullptr;
        h->release();
    }
}
UiaProviderCallback_ g_provider_callback = nullptr;

class UiaNode;
std::unordered_set<UiaNode *> g_live_nodes;
std::unordered_set<IUIAutomationElement_ *> g_live_elements;
uint64_t g_next_node_id = 1;
size_t g_uia_leak_baseline = 0;
void *g_uia_error_log_callback = nullptr;

struct UiaEventSub {
    LONG refs = 1;
    uintptr_t handle = 0;
    int event_id = 0;
    int scope = Scope_Element;
    std::vector<int> prop_ids;
    std::vector<int> cache_props;
    std::vector<int> root_rt_id;
    std::vector<HWND> windows;
    std::unordered_set<HWND> advised_focus_hwnds;
    HWND root_hwnd = nullptr;
    ProviderHolder *root_prov_holder = nullptr;
    UiaEventCallback_ c_callback = nullptr;
    /* Optional COM handlers (mutually exclusive with c_callback) */
    IUIAutomationEventHandler_ *com_ev_handler = nullptr;
    IUIAutomationPropertyChangedEventHandler_ *com_prop_handler = nullptr;
    IUIAutomationStructureChangedEventHandler_ *com_struct_handler = nullptr;
    IUIAutomationFocusChangedEventHandler_ *com_focus_handler = nullptr;
    IUIAutomationTextEditTextChangedEventHandler_ *com_textedit_handler = nullptr;
    IUIAutomationChangesEventHandler_ *com_changes_handler = nullptr;
    IUIAutomationNotificationEventHandler_ *com_notif_handler = nullptr;
    IUIAutomationActiveTextPositionChangedEventHandler_ *com_activetext_handler = nullptr;
    int textedit_change_type = 0;
    std::vector<int> change_types;
    bool is_v8_sub = false;

    bool has_com_handler() const
    {
        return com_ev_handler || com_prop_handler || com_struct_handler || com_focus_handler ||
               com_textedit_handler || com_changes_handler || com_notif_handler || com_activetext_handler;
    }
    void add_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_COLD({
            ProviderHolder *rph = root_prov_holder;
            auto *ev = com_ev_handler;
            auto *pr = com_prop_handler;
            auto *st = com_struct_handler;
            auto *fo = com_focus_handler;
            auto *te = com_textedit_handler;
            auto *ch = com_changes_handler;
            auto *no = com_notif_handler;
            auto *at = com_activetext_handler;
            delete this;
            if (rph) rph->release();
            tt::com_release_safe(ev);
            tt::com_release_safe(pr);
            tt::com_release_safe(st);
            tt::com_release_safe(fo);
            tt::com_release_safe(te);
            tt::com_release_safe(ch);
            tt::com_release_safe(no);
            tt::com_release_safe(at);
        });
    }
};
std::unordered_map<uintptr_t, UiaEventSub *> g_events;
uintptr_t g_next_event_handle = 0x2001u;

/* ---- UiaNode: COM-backed HUIANODE ---- */

class UiaNode final : public tt::IUnknown {
public:
    LONG refs_ = 1;
    ProviderHolder *prov_holder = nullptr;
    ProviderHolder *nc_holder = nullptr;
    ProviderHolder *hwnd_holder = nullptr;
    HWND hwnd = nullptr;
    HWND nav_parent_hwnd = nullptr;
    int nav_parent_layer = -1;
    uint64_t uid = 0;
    bool disconnected = false;
    bool prov_is_base_hwnd = false;

    static UiaNode *create(IRawElementProviderSimple_ *p, HWND h,
                           IRawElementProviderSimple_ *nc_p = nullptr, IRawElementProviderSimple_ *hw_p = nullptr,
                           bool is_base_hwnd = false)
    {
        ProviderHolder *ph = p ? ProviderHolder::create(p) : nullptr;
        tt::UnwindUndo ph_u(ph, uia_unwind_holder);
        ProviderHolder *nch = nc_p ? ProviderHolder::create(nc_p) : nullptr;
        tt::UnwindUndo nch_u(nch, uia_unwind_holder);
        ProviderHolder *hwh = hw_p ? ProviderHolder::create(hw_p) : nullptr;
        UiaNode *node = new (std::nothrow) UiaNode(ph, h, nch, hwh, is_base_hwnd);
        if (node) {
            pthread_mutex_lock(&g_uia_lock);
            if (!tt::try_hash_insert_probe(g_live_nodes)) {
                pthread_mutex_unlock(&g_uia_lock);
                node->prov_holder = nullptr;
                node->nc_holder = nullptr;
                node->hwnd_holder = nullptr;
                delete node;
                node = nullptr;
            } else {
                node->uid = g_next_node_id++;
                g_live_nodes.insert(node);
                pthread_mutex_unlock(&g_uia_lock);
            }
        }
        if (!node) {
            if (hwh) hwh->release();
            nch_u.end();
            if (nch) nch->release();
            ph_u.end();
            if (ph) ph->release();
            return nullptr;
        }
        nch_u.end();
        ph_u.end();
        return node;
    }

private:
    UiaNode(ProviderHolder *ph, HWND h, ProviderHolder *nch, ProviderHolder *hwh, bool is_base_hwnd)
        : prov_holder(ph), nc_holder(nch), hwnd_holder(hwh), hwnd(h), prov_is_base_hwnd(is_base_hwnd)
    {
    }

public:

    ~UiaNode()
    {
        /* Caller (Release / tt_UiaNodeRelease) has already erased from g_live_nodes and released holders */
        if (prov_holder) { ProviderHolder *o = prov_holder; prov_holder = nullptr; o->release(); }
        if (nc_holder) { ProviderHolder *o = nc_holder; nc_holder = nullptr; o->release(); }
        if (hwnd_holder) { ProviderHolder *o = hwnd_holder; hwnd_holder = nullptr; o->release(); }
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown) { AddRef(); *out = static_cast<tt::IUnknown *>(this); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    void addref_internal() { __atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        ProviderHolder *old = nullptr, *old_nc = nullptr, *old_hw = nullptr;
        pthread_mutex_lock(&g_uia_lock);
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) {
            g_live_nodes.erase(this);
            old = prov_holder; prov_holder = nullptr;
            old_nc = nc_holder; nc_holder = nullptr;
            old_hw = hwnd_holder; hwnd_holder = nullptr;
        }
        pthread_mutex_unlock(&g_uia_lock);
        if (r == 0) {
            if (old) old->release();
            if (old_nc) old_nc->release();
            if (old_hw) old_hw->release();
            delete this;
        }
        return (ULONG)r;
    }
};

static LONG clamp_coord_long(double v)
{
    if (isnan(v)) return 0;
    if (v <= (double)INT32_MIN) return INT32_MIN;
    if (v >= (double)INT32_MAX) return INT32_MAX;
    return (LONG)v;
}

IRawElementProviderSimple_ *invoke_provider_callback(HWND hwnd, int prov_type)
{
    UiaProviderCallback_ cb = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    cb = g_provider_callback;
    pthread_mutex_unlock(&g_uia_lock);
    if (!cb || !hwnd || !tt_code_callable((const void *)cb)) return nullptr;
    SAFEARRAY *sa = nullptr;
    { tt::AppCall app; sa = cb(hwnd, prov_type); }
    if (!sa || !tt_mem_readable(sa, sizeof(SAFEARRAY))) return nullptr;
    IRawElementProviderSimple_ *res = nullptr;
    {
        tt::UnwindUndo sa_undo(sa, [](void *p) { sa_destroy(static_cast<SAFEARRAY *>(p)); });
        tt::UnwindUndo res_undo(nullptr, uia_unwind_release);
        if (sa->cDims == 1 &&
            (sa->fFeatures & (0x0200u /* FADF_UNKNOWN */ | 0x0400u /* FADF_DISPATCH */)) &&
            sa->rgsabound[0].cElements > 0) {
            tt::IUnknown *unk = nullptr;
            LONG idx = sa->rgsabound[0].lLbound;
            if (sa_get_elem(sa, &idx, &unk) == S_OK && tt_probe_com_iface(unk, 3, true)) {
                tt::UnwindUndo unk_undo(unk, uia_unwind_release);
                HRESULT qhr = uia_qi_local(unk, IID_IRawElementProviderSimple_, &res);
                if (qhr != S_OK || !tt_probe_com_iface(res, 7, true)) {
                    if (qhr == S_OK) tt::com_release_safe(res);
                    res = nullptr;
                } else {
                    res_undo.held(res);
                }
                unk_undo.end();
                tt::com_release_safe(unk);
            }
        }
        sa_undo.end();
        sa_destroy(sa);
        res_undo.end();
    }
    return res;
}

void snapshot_node_extra_providers(UiaNode *node, IRawElementProviderSimple_ **out_nc,
                                   IRawElementProviderSimple_ **out_hw, HWND *out_parent_hwnd, int *out_parent_layer)
{
    if (out_nc) *out_nc = nullptr;
    if (out_hw) *out_hw = nullptr;
    if (out_parent_hwnd) *out_parent_hwnd = nullptr;
    if (out_parent_layer) *out_parent_layer = -1;
    if (!node) return;
    tt::CallRefs refs;
    ProviderHolder *hn = nullptr, *hh = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    if (!node->disconnected) {
        if (out_nc && node->nc_holder) { hn = node->nc_holder; hn->add_ref(); }
        if (out_hw && node->hwnd_holder) { hh = node->hwnd_holder; hh->add_ref(); }
    }
    if (out_parent_hwnd) *out_parent_hwnd = node->nav_parent_hwnd;
    if (out_parent_layer) *out_parent_layer = node->nav_parent_layer;
    pthread_mutex_unlock(&g_uia_lock);
    if (hn) refs.hold(hn, uia_unwind_holder);
    if (hh) refs.hold(hh, uia_unwind_holder);
    IRawElementProviderSimple_ *nc = nullptr, *hw = nullptr;
    if (hn) {
        IRawElementProviderSimple_ *p = hn->prov;
        if (p && tt::com_addref_safe(p)) { nc = p; refs.hold(nc, uia_unwind_release); }
        refs.undo(hn);
    }
    if (hh) {
        IRawElementProviderSimple_ *p = hh->prov;
        if (p && tt::com_addref_safe(p)) { hw = p; refs.hold(hw, uia_unwind_release); }
        refs.undo(hh);
    }
    if (nc) { refs.give(nc); *out_nc = nc; }
    if (hw) { refs.give(hw); *out_hw = hw; }
}

UiaNode *acquire_node(void *huianode)
{
    if (!huianode) return nullptr;
    UiaNode *cand = static_cast<UiaNode *>(huianode);
    pthread_mutex_lock(&g_uia_lock);
    auto it = g_live_nodes.find(cand);
    UiaNode *res = (it != g_live_nodes.end()) ? cand : nullptr;
    if (res) res->addref_internal();
    pthread_mutex_unlock(&g_uia_lock);
    return res;
}

/* Snapshot provider pointer + hwnd safely via host-refcounted ProviderHolder (zero guest calls under lock) */
bool snapshot_node_provider(UiaNode *node, IRawElementProviderSimple_ **out_prov, HWND *out_hwnd, bool *out_disc)
{
    *out_prov = nullptr;
    *out_hwnd = nullptr;
    *out_disc = true;
    if (!node) return false;
    ProviderHolder *h = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    *out_disc = node->disconnected;
    *out_hwnd = node->hwnd;
    if (!node->disconnected && node->prov_holder) {
        h = node->prov_holder;
        h->add_ref();
    }
    pthread_mutex_unlock(&g_uia_lock);
    if (h) {
        tt::CallRefs refs;
        refs.hold(h, uia_unwind_holder);
        IRawElementProviderSimple_ *p = h->prov;
        if (p && tt::com_addref_safe(p)) {
            refs.hold(p, uia_unwind_release);
            refs.undo(h);
            refs.give(p);
            *out_prov = p;
        } else {
            refs.undo(h);
        }
    }
    return !*out_disc;
}

/* ---- UiaHwndHostProvider: real HWND-backed IRawElementProviderSimple + Fragment ---- */

class UiaHwndHostProvider;
struct HwndFragmentTearOff final : IRawElementProviderFragment_ {
    UiaHwndHostProvider *owner;
    explicit HwndFragmentTearOff(UiaHwndHostProvider *o) : owner(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Navigate(int direction, IRawElementProviderFragment_ **pRetVal) override;
    HRESULT WINAPI GetRuntimeId(SAFEARRAY **pRetVal) override;
    HRESULT WINAPI get_BoundingRectangle(UiaRect_ *pRetVal) override;
    HRESULT WINAPI GetEmbeddedFragmentRoots(SAFEARRAY **pRetVal) override;
    HRESULT WINAPI SetFocus() override;
    HRESULT WINAPI get_FragmentRoot(IRawElementProviderFragmentRoot_ **pRetVal) override;
};

class UiaHwndHostProvider final : public IRawElementProviderSimple_ {
    LONG refs_ = 1;
    HWND hwnd_;
    HwndFragmentTearOff frag_{ this };

public:
    explicit UiaHwndHostProvider(HWND h) : hwnd_(h) {}
    HWND hwnd() const { return hwnd_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        GUID g = {};
        memcpy(&g, piid, sizeof g);
        if (g == IID_IUnknown || g == IID_IRawElementProviderSimple_) {
            AddRef();
            *out = static_cast<IRawElementProviderSimple_ *>(this);
            return S_OK;
        }
        if (g == IID_IRawElementProviderFragment_) {
            AddRef();
            *out = static_cast<IRawElementProviderFragment_ *>(&frag_);
            return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI get_ProviderOptions(int *pRetVal) override
    {
        if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
        *pRetVal = ProvOpt_ServerSideProvider;
        return S_OK;
    }
    HRESULT WINAPI GetPatternProvider(int, IUnknown **pRetVal) override
    {
        if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
        *pRetVal = nullptr;
        if (!is_valid_hwnd(hwnd_)) return UIA_E_ELEMENTNOTAVAILABLE_;
        return S_OK;
    }
    HRESULT WINAPI GetPropertyValue(int propertyId, VARIANT *pRetVal) override
    {
        if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
        VARIANT v = {};
        tt_VariantInit(&v);
        if (!is_valid_hwnd(hwnd_)) {
            memcpy(pRetVal, &v, sizeof v);
            return UIA_E_ELEMENTNOTAVAILABLE_;
        }
        const bool is_desktop = (hwnd_ == get_desktop_hwnd());
        switch (propertyId) {
        case PROP_NativeWindowHandle:
            v.vt = VT_I4;
            v.lVal = (LONG)(intptr_t)hwnd_;
            break;
        case PROP_ProcessId:
            v.vt = VT_I4;
            v.lVal = (LONG)get_window_pid(hwnd_);
            break;
        case PROP_RuntimeId: {
            int ids[2] = { 42, (int)(intptr_t)hwnd_ };
            SAFEARRAY *sa = make_int_safearray(ids, 2);
            if (!sa) return E_OUTOFMEMORY;
            v.vt = (VARTYPE)(VT_ARRAY | VT_I4);
            v.parray = sa;
            break;
        }
        case PROP_Name:
            v.vt = VT_BSTR;
            v.bstrVal = is_desktop ? bstr_lit(u"Desktop") : get_window_text_bstr(hwnd_);
            break;
        case PROP_ClassName:
            v.vt = VT_BSTR;
            v.bstrVal = is_desktop ? bstr_lit(u"#32769") : get_class_name_bstr(hwnd_);
            break;
        case PROP_FrameworkId:
            v.vt = VT_BSTR;
            v.bstrVal = bstr_lit(u"Win32");
            break;
        case PROP_ControlType: {
            tt_window *w = tt_window_get(hwnd_);
            v.vt = VT_I4;
            if (is_desktop) v.lVal = CT_Pane;
            else if (w && tt_is_child(w)) v.lVal = CT_Pane;
            else v.lVal = CT_Window;
            break;
        }
        case PROP_LocalizedControlType: {
            tt_window *w = tt_window_get(hwnd_);
            v.vt = VT_BSTR;
            v.bstrVal = bstr_lit((is_desktop || (w && tt_is_child(w))) ? u"pane" : u"window");
            break;
        }
        case PROP_BoundingRectangle: {
            RECT rc = {};
            if (get_window_rect(hwnd_, &rc)) {
                SAFEARRAY *sa = make_rect_safearray(rc);
                if (!sa) return E_OUTOFMEMORY;
                v.vt = (VARTYPE)(VT_ARRAY | VT_R8);
                v.parray = sa;
            }
            break;
        }
        case PROP_IsEnabled:
            v.vt = VT_BOOL;
            v.boolVal = (is_desktop || is_window_enabled(hwnd_)) ? VARIANT_TRUE : VARIANT_FALSE;
            break;
        case PROP_IsOffscreen:
            v.vt = VT_BOOL;
            v.boolVal = (is_desktop || is_window_visible(hwnd_)) ? VARIANT_FALSE : VARIANT_TRUE;
            break;
        case PROP_HasKeyboardFocus:
            v.vt = VT_BOOL;
            v.boolVal = (!is_desktop && get_focus_hwnd() == hwnd_) ? VARIANT_TRUE : VARIANT_FALSE;
            break;
        case PROP_IsKeyboardFocusable:
            v.vt = VT_BOOL;
            v.boolVal = (!is_desktop && is_window_enabled(hwnd_) && is_window_visible(hwnd_)) ? VARIANT_TRUE : VARIANT_FALSE;
            break;
        case PROP_IsControlElement:
        case PROP_IsContentElement:
            v.vt = VT_BOOL;
            v.boolVal = VARIANT_TRUE;
            break;
        case PROP_IsPassword:
            v.vt = VT_BOOL;
            v.boolVal = VARIANT_FALSE;
            break;
        case PROP_ProviderDescription:
            v.vt = VT_BSTR;
            v.bstrVal = format_provider_description(hwnd_, wlit(u"Hwnd"));
            break;
        default:
            break;
        }
        if (!tt_probe_poke_copy(pRetVal, &v, sizeof v)) {
            tt_VariantClear(&v);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_HostRawElementProvider(IRawElementProviderSimple_ **pRetVal) override
    {
        if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
        *pRetVal = nullptr;
        if (!is_valid_hwnd(hwnd_)) return UIA_E_ELEMENTNOTAVAILABLE_;
        return S_OK;
    }
};

HRESULT WINAPI HwndFragmentTearOff::QueryInterface(const GUID &iid, void **out) { return owner->QueryInterface(iid, out); }
ULONG WINAPI HwndFragmentTearOff::AddRef() { return owner->AddRef(); }
ULONG WINAPI HwndFragmentTearOff::Release() { return owner->Release(); }

static HWND find_first_toplevel_child()
{
    typedef BOOL (WINAPI *ew_t)(void *, LPARAM);
    static void *s_;
    auto pEnum = (ew_t)tt_cached_builtin(&s_, "user32", "EnumWindows");
    if (!pEnum) return nullptr;
    struct State { HWND first = nullptr; } st;
    auto cb = +[](HWND h, LPARAM lp) WINAPI -> BOOL {
        auto *s = (State *)(intptr_t)lp;
        if (!s->first) { s->first = h; return FALSE; }
        return TRUE;
    };
    pEnum((void *)cb, (LPARAM)(intptr_t)&st);
    return st.first;
}

static HWND find_last_toplevel_child()
{
    typedef BOOL (WINAPI *ew_t)(void *, LPARAM);
    static void *s_;
    auto pEnum = (ew_t)tt_cached_builtin(&s_, "user32", "EnumWindows");
    if (!pEnum) return nullptr;
    struct State { HWND last = nullptr; } st;
    auto cb = +[](HWND h, LPARAM lp) WINAPI -> BOOL {
        auto *s = (State *)(intptr_t)lp;
        s->last = h;
        return TRUE;
    };
    pEnum((void *)cb, (LPARAM)(intptr_t)&st);
    return st.last;
}

HRESULT WINAPI HwndFragmentTearOff::Navigate(int direction, IRawElementProviderFragment_ **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    HWND h = owner->hwnd();
    if (!is_valid_hwnd(h)) return UIA_E_ELEMENTNOTAVAILABLE_;
    HWND desk = get_desktop_hwnd();
    HWND target = nullptr;
    switch (direction) {
    case Nav_Parent:
        if (h != desk) target = get_parent_hwnd(h);
        break;
    case Nav_FirstChild:
        target = (h == desk) ? find_first_toplevel_child() : get_window_rel(h, 5u /* GW_CHILD */);
        break;
    case Nav_LastChild:
        if (h == desk) {
            target = find_last_toplevel_child();
        } else {
            HWND c = get_window_rel(h, 5u /* GW_CHILD */);
            if (c) target = get_window_rel(c, 1u /* GW_HWNDLAST */);
        }
        break;
    case Nav_NextSibling:
        if (h != desk) target = get_window_rel(h, 2u /* GW_HWNDNEXT */);
        break;
    case Nav_PreviousSibling:
        if (h != desk) target = get_window_rel(h, 3u /* GW_HWNDPREV */);
        break;
    default:
        return E_INVALIDARG;
    }
    if (!target || target == h || !is_valid_hwnd(target)) return S_OK;
    UiaHwndHostProvider *hp = new (std::nothrow) UiaHwndHostProvider(target);
    if (!hp) return E_OUTOFMEMORY;
    HRESULT hr = hp->QueryInterface(IID_IRawElementProviderFragment_, (void **)pRetVal);
    hp->Release();
    return hr;
}

HRESULT WINAPI HwndFragmentTearOff::GetRuntimeId(SAFEARRAY **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal) || !tt_poke_zero(pRetVal, sizeof *pRetVal)) return E_POINTER;
    int ids[2] = { 42, (int)(intptr_t)owner->hwnd() };
    SAFEARRAY *sa = make_int_safearray(ids, 2);
    if (!sa) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(pRetVal, &sa, sizeof sa)) { sa_destroy(sa); return E_POINTER; }
    return S_OK;
}

HRESULT WINAPI HwndFragmentTearOff::get_BoundingRectangle(UiaRect_ *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    RECT rc = {};
    UiaRect_ ur = {};
    if (get_window_rect(owner->hwnd(), &rc)) {
        ur.left = (double)rc.left;
        ur.top = (double)rc.top;
        ur.width = (double)(rc.right - rc.left);
        ur.height = (double)(rc.bottom - rc.top);
    }
    memcpy(pRetVal, &ur, sizeof ur);
    return S_OK;
}

HRESULT WINAPI HwndFragmentTearOff::GetEmbeddedFragmentRoots(SAFEARRAY **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    if (!is_valid_hwnd(owner->hwnd())) return UIA_E_ELEMENTNOTAVAILABLE_;
    return S_OK;
}

HRESULT WINAPI HwndFragmentTearOff::SetFocus()
{
    typedef HWND (WINAPI *sf_t)(HWND);
    static void *s_;
    auto pSf = (sf_t)tt_cached_builtin(&s_, "user32", "SetFocus");
    if (pSf && owner->hwnd() != get_desktop_hwnd()) pSf(owner->hwnd());
    return S_OK;
}

HRESULT WINAPI HwndFragmentTearOff::get_FragmentRoot(IRawElementProviderFragmentRoot_ **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    if (!is_valid_hwnd(owner->hwnd())) return UIA_E_ELEMENTNOTAVAILABLE_;
    return S_OK;
}

/* ---- UiaIAccessibleProvider: wraps IAccessible + childId as IRawElementProviderSimple ---- */

int role_to_control_type(LONG role)
{
    switch (role) {
    case 9:  return CT_Window;      /* ROLE_SYSTEM_WINDOW */
    case 1:  return CT_TitleBar;    /* ROLE_SYSTEM_TITLEBAR */
    case 2:  return CT_MenuBar;     /* ROLE_SYSTEM_MENUBAR */
    case 3:  return CT_ScrollBar;   /* ROLE_SYSTEM_SCROLLBAR */
    case 10: return CT_Pane;        /* ROLE_SYSTEM_CLIENT */
    case 11: return CT_Menu;        /* ROLE_SYSTEM_MENUPOPUP */
    case 12: return CT_MenuItem;    /* ROLE_SYSTEM_MENUITEM */
    case 13: return CT_ToolTip;     /* ROLE_SYSTEM_TOOLTIP */
    case 15: return CT_Document;    /* ROLE_SYSTEM_DOCUMENT */
    case 16: return CT_Pane;        /* ROLE_SYSTEM_PANE */
    case 20: return CT_Group;       /* ROLE_SYSTEM_GROUPING */
    case 22: return CT_ToolBar;     /* ROLE_SYSTEM_TOOLBAR */
    case 23: return CT_StatusBar;   /* ROLE_SYSTEM_STATUSBAR */
    case 30: return CT_Hyperlink;   /* ROLE_SYSTEM_LINK */
    case 33: return CT_List;        /* ROLE_SYSTEM_LIST */
    case 34: return CT_ListItem;    /* ROLE_SYSTEM_LISTITEM */
    case 35: return CT_Tree;        /* ROLE_SYSTEM_OUTLINE */
    case 36: return CT_TreeItem;    /* ROLE_SYSTEM_OUTLINEITEM */
    case 37: return CT_TabItem;     /* ROLE_SYSTEM_PAGETAB */
    case 40: return CT_Image;       /* ROLE_SYSTEM_GRAPHIC */
    case 41: return CT_Text;        /* ROLE_SYSTEM_STATICTEXT */
    case 42: return CT_Edit;        /* ROLE_SYSTEM_TEXT */
    case 43: return CT_Button;      /* ROLE_SYSTEM_PUSHBUTTON */
    case 44: return CT_CheckBox;    /* ROLE_SYSTEM_CHECKBUTTON */
    case 45: return CT_RadioButton; /* ROLE_SYSTEM_RADIOBUTTON */
    case 46: return CT_ComboBox;    /* ROLE_SYSTEM_COMBOBOX */
    case 48: return CT_ProgressBar; /* ROLE_SYSTEM_PROGRESSBAR */
    case 51: return CT_Slider;      /* ROLE_SYSTEM_SLIDER */
    case 60: return CT_Tab;         /* ROLE_SYSTEM_PAGETABLIST */
    default: return CT_Custom;
    }
}

} // anonymous namespace
namespace tt_uia {

class UiaIAccessibleProvider;
class LegacyAccTearOff final : public ILegacyIAccessibleProvider_ {
    UiaIAccessibleProvider *owner_;
public:
    explicit LegacyAccTearOff(UiaIAccessibleProvider *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Select(LONG flagsSelect) override;
    HRESULT WINAPI DoDefaultAction() override;
    HRESULT WINAPI SetValue(const WCHAR *szValue) override;
    HRESULT WINAPI GetIAccessible(IAccessible_uia_ **ppAccessible) override;
    HRESULT WINAPI get_ChildId(int *pRetVal) override;
    HRESULT WINAPI get_Name(BSTR *pszName) override;
    HRESULT WINAPI get_Value(BSTR *pszValue) override;
    HRESULT WINAPI get_Description(BSTR *pszDescription) override;
    HRESULT WINAPI get_Role(DWORD *pdwRole) override;
    HRESULT WINAPI get_State(DWORD *pdwState) override;
    HRESULT WINAPI get_Help(BSTR *pszHelp) override;
    HRESULT WINAPI get_KeyboardShortcut(BSTR *pszKeyboardShortcut) override;
    HRESULT WINAPI GetSelection(SAFEARRAY **pvarSelectedChildren) override;
    HRESULT WINAPI get_DefaultAction(BSTR *pszDefaultAction) override;
};

class AccFragmentTearOff final : public IRawElementProviderFragment_ {
    UiaIAccessibleProvider *owner_;
public:
    explicit AccFragmentTearOff(UiaIAccessibleProvider *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI Navigate(int direction, IRawElementProviderFragment_ **pRetVal) override;
    HRESULT WINAPI GetRuntimeId(SAFEARRAY **pRetVal) override;
    HRESULT WINAPI get_BoundingRectangle(UiaRect_ *pRetVal) override;
    HRESULT WINAPI GetEmbeddedFragmentRoots(SAFEARRAY **pRetVal) override;
    HRESULT WINAPI SetFocus() override;
    HRESULT WINAPI get_FragmentRoot(IRawElementProviderFragmentRoot_ **pRetVal) override;
};

class AccFragmentRootTearOff final : public IRawElementProviderFragmentRoot_ {
    UiaIAccessibleProvider *owner_;
public:
    explicit AccFragmentRootTearOff(UiaIAccessibleProvider *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI ElementProviderFromPoint(double x, double y, IRawElementProviderFragment_ **pRetVal) override;
    HRESULT WINAPI GetFocus(IRawElementProviderFragment_ **pRetVal) override;
};

class AccWinEventTearOff final : public IProxyProviderWinEventHandler_ {
    UiaIAccessibleProvider *owner_;
public:
    explicit AccWinEventTearOff(UiaIAccessibleProvider *o) : owner_(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI RespondToWinEvent(DWORD idWinEvent, HWND hwnd, LONG idObject, LONG idChild, IProxyProviderWinEventSink_ *pSink) override;
};

template <class T> using UiaSelfPin = tt::SelfPin<T>;

class UiaIAccessibleProvider final : public IRawElementProviderSimple_ {
    LONG refs_ = 1;
public:
    IAccessible_uia_ *acc_;
    LONG child_id_;
    IAccessible_uia_ *parent_acc_ = nullptr;
    LONG child_index_ = 0;
    IUnknown *pattern_ = nullptr;
    LegacyAccTearOff legacy_to_{ this };
    AccFragmentTearOff frag_to_{ this };
    AccFragmentRootTearOff froot_to_{ this };
    AccWinEventTearOff winev_to_{ this };
    UiaIAccessibleProvider(IAccessible_uia_ *acc, LONG cid, IAccessible_uia_ *pacc = nullptr, LONG cidx = 0)
        : acc_(nullptr), child_id_(cid), parent_acc_(nullptr), child_index_(cidx)
    {
        tt::UnwindUndo self_u(this, destroy_cb);
        if (acc && tt::com_addref_safe(acc)) acc_ = acc;
        if (pacc && tt::com_addref_safe(pacc)) parent_acc_ = pacc;
        self_u.end();
    }
    static void destroy_cb(void *x)
    {
        auto *self = static_cast<UiaIAccessibleProvider *>(x);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo cont(self, destroy_cb);
            if (auto *u = self->pattern_) { self->pattern_ = nullptr; tt::com_release_safe(u); }
            if (auto *pa = self->parent_acc_) { self->parent_acc_ = nullptr; tt::com_release_safe(pa); }
            if (auto *a = self->acc_) { self->acc_ = nullptr; tt::com_release_safe(a); }
            cont.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(UiaIAccessibleProvider *p) { destroy_cb(p); }
    ~UiaIAccessibleProvider() = default;
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_INVALIDARG;
        if (*piid == IID_ILegacyIAccessibleProvider_) {
            *out = static_cast<ILegacyIAccessibleProvider_ *>(&legacy_to_);
            AddRef();
            return S_OK;
        }
        if (*piid == IID_IRawElementProviderFragment_) {
            *out = static_cast<IRawElementProviderFragment_ *>(&frag_to_);
            AddRef();
            return S_OK;
        }
        if (*piid == IID_IRawElementProviderFragmentRoot_) {
            *out = static_cast<IRawElementProviderFragmentRoot_ *>(&froot_to_);
            AddRef();
            return S_OK;
        }
        if (*piid == IID_IProxyProviderWinEventHandler_) {
            *out = static_cast<IProxyProviderWinEventHandler_ *>(&winev_to_);
            AddRef();
            return S_OK;
        }
        HRESULT hr = tt_com_qi_check1(piid, out, &IID_IRawElementProviderSimple_, true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<IRawElementProviderSimple_ *>(this),
                                     static_cast<IRawElementProviderSimple_ *>(this));
    }
    HRESULT WINAPI get_ProviderOptions(int *pRetVal) override
    {
        if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
        *pRetVal = ProvOpt_ServerSideProvider;
        return S_OK;
    }
    HRESULT WINAPI GetPatternProvider(int patternId, IUnknown **pRetVal) override
    {
        if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
        *pRetVal = nullptr;
        if (patternId == 10018 /* UIA_LegacyIAccessiblePatternId */) {
            *pRetVal = static_cast<IUnknown *>(this);
            AddRef();
            return S_OK;
        }
        UiaSelfPin<UiaIAccessibleProvider> self_pin(this);
        IUnknown *pat = pattern_;
        if (pat && tt::com_addref_safe(pat)) {
            if (!tt_probe_poke_copy(pRetVal, &pat, sizeof pat)) {
                tt::com_release_safe(pat);
                return E_POINTER;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI GetPropertyValue(int propertyId, VARIANT *pRetVal) override
    {
        if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
        UiaSelfPin<UiaIAccessibleProvider> self_pin(this);
        VARIANT v = {};
        tt_VariantInit(&v);
        if (!acc_) { memcpy(pRetVal, &v, sizeof v); return S_OK; }

        VARIANT cid = {};
        cid.vt = VT_I4;
        cid.lVal = child_id_;

        switch (propertyId) {
        case PROP_Name:
        case PROP_Legacy_Name: {
            BSTR b = nullptr;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {10})) { tt::AppCall app; hr = acc_->get_accName(cid, &b); }
            if (hr == S_OK && b) { v.vt = VT_BSTR; v.bstrVal = b; }
            break;
        }
        case PROP_Value_Value:
        case PROP_Legacy_Value: {
            BSTR b = nullptr;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {11})) { tt::AppCall app; hr = acc_->get_accValue(cid, &b); }
            if (hr == S_OK && b) { v.vt = VT_BSTR; v.bstrVal = b; }
            break;
        }
        case PROP_Legacy_Description: {
            BSTR b = nullptr;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {12})) { tt::AppCall app; hr = acc_->get_accDescription(cid, &b); }
            if (hr == S_OK && b) { v.vt = VT_BSTR; v.bstrVal = b; }
            break;
        }
        case PROP_HelpText:
        case PROP_Legacy_Help: {
            BSTR b = nullptr;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {15})) { tt::AppCall app; hr = acc_->get_accHelp(cid, &b); }
            if (hr == S_OK && b) { v.vt = VT_BSTR; v.bstrVal = b; }
            break;
        }
        case PROP_AccessKey:
        case PROP_Legacy_Shortcut: {
            BSTR b = nullptr;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {17})) { tt::AppCall app; hr = acc_->get_accKeyboardShortcut(cid, &b); }
            if (hr == S_OK && b) { v.vt = VT_BSTR; v.bstrVal = b; }
            break;
        }
        case PROP_Legacy_DefaultAction: {
            BSTR b = nullptr;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {20})) { tt::AppCall app; hr = acc_->get_accDefaultAction(cid, &b); }
            if (hr == S_OK && b) { v.vt = VT_BSTR; v.bstrVal = b; }
            break;
        }
        case PROP_Legacy_ChildId:
            v.vt = VT_I4;
            v.lVal = child_id_;
            break;
        case PROP_Legacy_Role:
        case PROP_ControlType: {
            VARIANT rv = {};
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {13})) { tt::AppCall app; hr = acc_->get_accRole(cid, &rv); }
            if (hr == S_OK && rv.vt == VT_I4) {
                v.vt = VT_I4;
                v.lVal = (propertyId == PROP_Legacy_Role) ? rv.lVal : role_to_control_type(rv.lVal);
            }
            tt_VariantClear(&rv);
            break;
        }
        case PROP_Legacy_State:
        case PROP_IsEnabled:
        case PROP_IsOffscreen:
        case PROP_HasKeyboardFocus:
        case PROP_IsKeyboardFocusable: {
            VARIANT sv = {};
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {14})) { tt::AppCall app; hr = acc_->get_accState(cid, &sv); }
            if (hr == S_OK && sv.vt == VT_I4) {
                LONG st = sv.lVal;
                if (propertyId == PROP_Legacy_State) { v.vt = VT_I4; v.lVal = st; }
                else if (propertyId == PROP_IsEnabled) { v.vt = VT_BOOL; v.boolVal = (st & 0x00000001) ? VARIANT_FALSE : VARIANT_TRUE; }
                else if (propertyId == PROP_IsOffscreen) { v.vt = VT_BOOL; v.boolVal = (st & 0x00018000) ? VARIANT_TRUE : VARIANT_FALSE; }
                else if (propertyId == PROP_HasKeyboardFocus) { v.vt = VT_BOOL; v.boolVal = (st & 0x00000004) ? VARIANT_TRUE : VARIANT_FALSE; }
                else { v.vt = VT_BOOL; v.boolVal = (st & 0x00100000) ? VARIANT_TRUE : VARIANT_FALSE; }
            }
            tt_VariantClear(&sv);
            break;
        }
        case PROP_BoundingRectangle: {
            LONG x = 0, y = 0, cx = 0, cy = 0;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(acc_, {22})) { tt::AppCall app; hr = acc_->accLocation(&x, &y, &cx, &cy, cid); }
            if (hr == S_OK) {
                RECT rc = { x, y, x + cx, y + cy };
                SAFEARRAY *sa = make_rect_safearray(rc);
                if (sa) { v.vt = (VARTYPE)(VT_ARRAY | VT_R8); v.parray = sa; }
            }
            break;
        }
        case PROP_IsControlElement:
        case PROP_IsContentElement:
            v.vt = VT_BOOL;
            v.boolVal = VARIANT_TRUE;
            break;
        case PROP_ProviderDescription:
            v.vt = VT_BSTR;
            v.bstrVal = format_provider_description(nullptr, wlit(u"MSAA Proxy"));
            break;
        default:
            break;
        }
        if (!tt_probe_poke_copy(pRetVal, &v, sizeof v)) {
            tt_VariantClear(&v);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_HostRawElementProvider(IRawElementProviderSimple_ **pRetVal) override
    {
        if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
        *pRetVal = nullptr;
        UiaSelfPin<UiaIAccessibleProvider> self_pin(this);
        if (!acc_ || child_id_ != 0 || !tt_probe_com_slots(acc_, {0})) return S_OK;
        struct HostStage { GUID iid; void *ow; };
        auto *st = static_cast<HostStage *>(tt_heap_alloc(sizeof(HostStage), true));
        if (!st) return E_OUTOFMEMORY;
        tt::UnwindUndo st_u(st, tt_heap_free);
        st->iid = IID_IOleWindow_;
        HRESULT qhr = E_NOINTERFACE;
        { tt::AppCall app; qhr = acc_->QueryInterface(st->iid, &st->ow); }
        auto *ow = static_cast<IOleWindow_uia_ *>(st->ow);
        st_u.end();
        tt_heap_free(st);
        if (qhr == S_OK && ow) {
            tt::UnwindUndo ow_u(ow, [](void *p) { tt::com_release_safe(static_cast<IOleWindow_uia_ *>(p)); });
            HWND h = nullptr;
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(ow, {3})) {
                auto *gh = static_cast<HWND *>(tt_heap_alloc(sizeof(HWND), true));
                if (!gh) { ow_u.end(); tt::com_release_safe(ow); return E_OUTOFMEMORY; }
                tt::UnwindUndo gh_u(gh, tt_heap_free);
                { tt::AppCall app; hr = ow->GetWindow(gh); }
                h = *gh;
                gh_u.end();
                tt_heap_free(gh);
            }
            ow_u.end();
            tt::com_release_safe(ow);
            if (hr == S_OK && h && is_valid_hwnd(h))
                return tt_UiaHostProviderFromHwnd(h, pRetVal);
        }
        return S_OK;
    }
};

HRESULT WINAPI LegacyAccTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI LegacyAccTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI LegacyAccTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI LegacyAccTearOff::Select(LONG flagsSelect)
{
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {21})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->accSelect(flagsSelect, cid);
}
HRESULT WINAPI LegacyAccTearOff::DoDefaultAction()
{
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {25})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->accDoDefaultAction(cid);
}
HRESULT WINAPI LegacyAccTearOff::SetValue(const WCHAR *szValue)
{
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {27})) return E_FAIL;
    BSTR b = nullptr;
    if (szValue) {
        size_t len = 0;
        if (!tt_peek_len(szValue, &len) || len > (size_t)UINT_MAX) return E_INVALIDARG;
        b = tt_alloc_bstr(nullptr, len);
        if (!b) return E_OUTOFMEMORY;
        if (len > 0 && !tt_peek_copy(b, szValue, len * sizeof(WCHAR))) {
            tt_SysFreeString(b);
            return E_INVALIDARG;
        }
    }
    tt::UnwindUndo b_undo(b, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    HRESULT hr;
    { tt::AppCall app; hr = owner_->acc_->put_accValue(cid, b); }
    b_undo.end();
    if (b) tt_SysFreeString(b);
    return hr;
}
HRESULT WINAPI LegacyAccTearOff::GetIAccessible(IAccessible_uia_ **ppAccessible)
{
    if (!ppAccessible || !tt_mem_writable(ppAccessible, sizeof *ppAccessible)) return E_POINTER;
    *ppAccessible = nullptr;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    IAccessible_uia_ *acc = owner_->acc_;
    if (!acc) return S_OK;
    if (!tt::com_addref_safe(acc)) return E_FAIL;
    if (!tt_poke_copy(ppAccessible, &acc, sizeof acc)) {
        tt::com_release_safe(acc);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI LegacyAccTearOff::get_ChildId(int *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = (int)owner_->child_id_;
    return S_OK;
}
HRESULT WINAPI LegacyAccTearOff::get_Name(BSTR *pszName)
{
    if (!pszName || !tt_mem_writable(pszName, sizeof *pszName)) return E_POINTER;
    *pszName = nullptr;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {10})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->get_accName(cid, pszName);
}
HRESULT WINAPI LegacyAccTearOff::get_Value(BSTR *pszValue)
{
    if (!pszValue || !tt_mem_writable(pszValue, sizeof *pszValue)) return E_POINTER;
    *pszValue = nullptr;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {11})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->get_accValue(cid, pszValue);
}
HRESULT WINAPI LegacyAccTearOff::get_Description(BSTR *pszDescription)
{
    if (!pszDescription || !tt_mem_writable(pszDescription, sizeof *pszDescription)) return E_POINTER;
    *pszDescription = nullptr;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {12})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->get_accDescription(cid, pszDescription);
}
HRESULT WINAPI LegacyAccTearOff::get_Role(DWORD *pdwRole)
{
    if (!pdwRole || !tt_mem_writable(pdwRole, sizeof *pdwRole)) return E_POINTER;
    *pdwRole = 0;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {13})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    VARIANT rv = {};
    HRESULT hr;
    { tt::AppCall app; hr = owner_->acc_->get_accRole(cid, &rv); }
    if (hr == S_OK && rv.vt == VT_I4) {
        DWORD val = (DWORD)rv.lVal;
        if (!tt_poke_copy(pdwRole, &val, sizeof val)) hr = E_POINTER;
    }
    tt_VariantClear(&rv);
    return hr;
}
HRESULT WINAPI LegacyAccTearOff::get_State(DWORD *pdwState)
{
    if (!pdwState || !tt_mem_writable(pdwState, sizeof *pdwState)) return E_POINTER;
    *pdwState = 0;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {14})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    VARIANT sv = {};
    HRESULT hr;
    { tt::AppCall app; hr = owner_->acc_->get_accState(cid, &sv); }
    if (hr == S_OK && sv.vt == VT_I4) {
        DWORD val = (DWORD)sv.lVal;
        if (!tt_poke_copy(pdwState, &val, sizeof val)) hr = E_POINTER;
    }
    tt_VariantClear(&sv);
    return hr;
}
HRESULT WINAPI LegacyAccTearOff::get_Help(BSTR *pszHelp)
{
    if (!pszHelp || !tt_mem_writable(pszHelp, sizeof *pszHelp)) return E_POINTER;
    *pszHelp = nullptr;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {15})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->get_accHelp(cid, pszHelp);
}
HRESULT WINAPI LegacyAccTearOff::get_KeyboardShortcut(BSTR *pszKeyboardShortcut)
{
    if (!pszKeyboardShortcut || !tt_mem_writable(pszKeyboardShortcut, sizeof *pszKeyboardShortcut)) return E_POINTER;
    *pszKeyboardShortcut = nullptr;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {17})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->get_accKeyboardShortcut(cid, pszKeyboardShortcut);
}
HRESULT WINAPI LegacyAccTearOff::GetSelection(SAFEARRAY **pvarSelectedChildren)
{
    if (!pvarSelectedChildren || !tt_mem_writable(pvarSelectedChildren, sizeof *pvarSelectedChildren)) return E_POINTER;
    *pvarSelectedChildren = nullptr;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {19})) return E_FAIL;
    VARIANT sel = {};
    tt_VariantInit(&sel);
    HRESULT hr;
    { tt::AppCall app; hr = owner_->acc_->get_accSelection(&sel); }
    IDispatch *sel_disp = (sel.vt == VT_DISPATCH) ? sel.pdispVal : nullptr;
    if (sel_disp) { sel.vt = VT_EMPTY; sel.pdispVal = nullptr; }
    tt::UnwindUndo sel_u(sel_disp, [](void *p) { if (p) tt::com_release_safe(static_cast<IDispatch *>(p)); });
    if (hr == S_OK && (sel.vt == VT_I4 || sel_disp)) {
        UiaIAccessibleProvider *item = nullptr;
        bool need_item = false;
        if (sel.vt == VT_I4) {
            need_item = true;
            item = new (std::nothrow) UiaIAccessibleProvider(owner_->acc_, sel.lVal);
        } else if (tt_probe_com_slots(sel_disp, {0})) {
            IAccessible_uia_ *sa_acc = nullptr;
            HRESULT qhr = uia_qi_local(sel_disp, IID_IAccessible_, &sa_acc);
            if (qhr == S_OK && sa_acc) {
                tt::UnwindUndo sa_u(sa_acc, uia_unwind_release);
                need_item = true;
                item = new (std::nothrow) UiaIAccessibleProvider(sa_acc, 0);
                tt::UnwindUndo item_u(static_cast<IUnknown *>(item), uia_unwind_release);
                sa_u.end();
                tt::com_release_safe(sa_acc);
                item_u.end();
            }
        }
        if (need_item && !item) {
            hr = E_OUTOFMEMORY;
        } else if (item) {
            SAFEARRAY *sa = sa_create_vec(VT_UNKNOWN, 0, 1);
            if (!sa) {
                item->Release();
                hr = E_OUTOFMEMORY;
            } else {
                IUnknown **d = nullptr;
                HRESULT ahr = sa_access(sa, (void **)&d);
                if (ahr == S_OK && d) {
                    d[0] = static_cast<IUnknown *>(item);
                    sa_unaccess(sa);
                    if (!tt_poke_copy(pvarSelectedChildren, &sa, sizeof sa)) {
                        sa_destroy(sa);
                        hr = E_POINTER;
                    }
                } else {
                    if (d) sa_unaccess(sa);
                    sa_destroy(sa);
                    item->Release();
                    hr = (ahr < 0) ? ahr : E_OUTOFMEMORY;
                }
            }
        }
    }
    sel_u.end();
    if (sel_disp) tt::com_release_safe(sel_disp);
    tt_VariantClear(&sel);
    return (hr >= 0) ? S_OK : hr;
}
HRESULT WINAPI LegacyAccTearOff::get_DefaultAction(BSTR *pszDefaultAction)
{
    if (!pszDefaultAction || !tt_mem_writable(pszDefaultAction, sizeof *pszDefaultAction)) return E_POINTER;
    *pszDefaultAction = nullptr;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {20})) return E_FAIL;
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->get_accDefaultAction(cid, pszDefaultAction);
}

static HRESULT wrap_acc_as_frag(IAccessible_uia_ *acc, LONG cid, IRawElementProviderFragment_ **out,
                                IAccessible_uia_ *pacc = nullptr, LONG cidx = 0)
{
    auto *p = new (std::nothrow) UiaIAccessibleProvider(acc, cid, pacc, cidx);
    if (!p) return E_OUTOFMEMORY;
    IRawElementProviderFragment_ *f = nullptr;
    HRESULT hr = p->QueryInterface(IID_IRawElementProviderFragment_, (void **)&f);
    p->Release();
    if (hr == S_OK && !tt_poke_copy(out, &f, sizeof f)) {
        if (f) f->Release();
        return E_POINTER;
    }
    return hr;
}

static bool acc_is_invisible(IAccessible_uia_ *acc, LONG cid)
{
    if (!tt_probe_com_slots(acc, {14})) return false;
    VARIANT vcid = {}; vcid.vt = VT_I4; vcid.lVal = cid;
    VARIANT sv = {};
    bool inv = false;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = acc->get_accState(vcid, &sv); }
    if (hr == S_OK && sv.vt == VT_I4)
        inv = (sv.lVal & 0x00008000 /* STATE_SYSTEM_INVISIBLE */) != 0;
    tt_VariantClear(&sv);
    return inv;
}

static HRESULT find_visible_acc_child(IAccessible_uia_ *parent, LONG start, LONG step, IRawElementProviderFragment_ **out)
{
    if (!tt_probe_com_slots(parent, {8, 9})) return S_OK;
    LONG cnt = 0;
    HRESULT chr = E_FAIL;
    { tt::AppCall app; chr = parent->get_accChildCount(&cnt); }
    if (chr != S_OK || cnt <= 0) return S_OK;
    for (LONG i = start; i >= 1 && i <= cnt; i += step) {
        VARIANT vcid = {}; vcid.vt = VT_I4; vcid.lVal = i;
        IDispatch *ch = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = parent->get_accChild(vcid, &ch); }
        if (hr == S_OK && ch) {
            tt::UnwindUndo ch_u(ch, uia_unwind_release);
            if (tt_probe_com_slots(ch, {0})) {
                IAccessible_uia_ *ca = nullptr;
                HRESULT qhr = uia_qi_local(ch, IID_IAccessible_, &ca);
                if (qhr == S_OK && ca) {
                    tt::UnwindUndo ca_u(ca, uia_unwind_release);
                    bool inv = acc_is_invisible(ca, 0);
                    if (!inv) {
                        IRawElementProviderFragment_ *frag = nullptr;
                        HRESULT whr = wrap_acc_as_frag(ca, 0, &frag, parent, i);
                        tt::UnwindUndo frag_u(frag, uia_unwind_release);
                        ca_u.end();
                        tt::com_release_safe(ca);
                        ch_u.end();
                        tt::com_release_safe(ch);
                        frag_u.end();
                        if (whr == S_OK && !tt_poke_copy(out, &frag, sizeof frag)) {
                            tt::com_release_safe(frag);
                            return E_POINTER;
                        }
                        return whr;
                    }
                    ca_u.end();
                    tt::com_release_safe(ca);
                }
            }
            ch_u.end();
            tt::com_release_safe(ch);
        } else if (hr == S_FALSE) {
            if (!acc_is_invisible(parent, i))
                return wrap_acc_as_frag(parent, i, out, parent, i);
        }
    }
    return S_OK;
}

HRESULT WINAPI AccFragmentTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AccFragmentTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AccFragmentTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI AccFragmentTearOff::Navigate(int direction, IRawElementProviderFragment_ **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    if (direction < Nav_Parent || direction > Nav_LastChild) return E_INVALIDARG;
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (direction == Nav_Parent) {
        if (owner_->child_id_ != 0)
            return wrap_acc_as_frag(owner_->acc_, 0, pRetVal);
        IDispatch *disp = nullptr;
        HRESULT phr = E_FAIL;
        if (tt_probe_com_slots(owner_->acc_, {7})) { tt::AppCall app; phr = owner_->acc_->get_accParent(&disp); }
        if (phr == S_OK && disp) {
            tt::UnwindUndo disp_u(disp, uia_unwind_release);
            if (tt_probe_com_slots(disp, {0})) {
                IAccessible_uia_ *pa = nullptr;
                HRESULT qhr = uia_qi_local(disp, IID_IAccessible_, &pa);
                if (qhr == S_OK && pa) {
                    tt::UnwindUndo pa_u(pa, uia_unwind_release);
                    IRawElementProviderFragment_ *frag = nullptr;
                    HRESULT hr = wrap_acc_as_frag(pa, 0, &frag);
                    tt::UnwindUndo frag_u(frag, uia_unwind_release);
                    pa_u.end();
                    tt::com_release_safe(pa);
                    disp_u.end();
                    tt::com_release_safe(disp);
                    frag_u.end();
                    if (hr == S_OK && !tt_poke_copy(pRetVal, &frag, sizeof frag)) {
                        tt::com_release_safe(frag);
                        return E_POINTER;
                    }
                    return hr;
                }
            }
            disp_u.end();
            tt::com_release_safe(disp);
        }
        return S_OK;
    }
    if (direction == Nav_FirstChild || direction == Nav_LastChild) {
        if (owner_->child_id_ != 0) return S_OK;
        LONG cnt = 0;
        HRESULT chr = E_FAIL;
        if (tt_probe_com_slots(owner_->acc_, {8})) { tt::AppCall app; chr = owner_->acc_->get_accChildCount(&cnt); }
        if (chr == S_OK && cnt > 0) {
            LONG start = (direction == Nav_FirstChild) ? 1 : cnt;
            LONG step = (direction == Nav_FirstChild) ? 1 : -1;
            return find_visible_acc_child(owner_->acc_, start, step, pRetVal);
        }
        return S_OK;
    }
    IAccessible_uia_ *parent = (owner_->child_id_ != 0) ? owner_->acc_ : owner_->parent_acc_;
    LONG idx = (owner_->child_id_ != 0) ? owner_->child_id_ : owner_->child_index_;
    if (parent && idx >= 1) {
        LONG step = (direction == Nav_NextSibling) ? 1 : -1;
        return find_visible_acc_child(parent, idx + step, step, pRetVal);
    }
    return S_OK;
}
HRESULT WINAPI AccFragmentTearOff::GetRuntimeId(SAFEARRAY **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    int ids[3] = { 42, (int)(uintptr_t)owner_->acc_, (int)owner_->child_id_ };
    SAFEARRAY *sa = make_int_safearray(ids, 3);
    if (!sa) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(pRetVal, &sa, sizeof sa)) { sa_destroy(sa); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI AccFragmentTearOff::get_BoundingRectangle(UiaRect_ *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    UiaRect_ r = { 0.0, 0.0, 0.0, 0.0 };
    if (!owner_->acc_) { memcpy(pRetVal, &r, sizeof r); return UIA_E_ELEMENTNOTAVAILABLE_; }
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    VARIANT sv = {};
    bool offscreen = false;
    HRESULT shr = E_FAIL;
    if (tt_probe_com_slots(owner_->acc_, {14})) { tt::AppCall app; shr = owner_->acc_->get_accState(cid, &sv); }
    if (shr == S_OK && sv.vt == VT_I4)
        offscreen = (sv.lVal & 0x00018000 /* STATE_SYSTEM_INVISIBLE | STATE_SYSTEM_OFFSCREEN */) != 0;
    tt_VariantClear(&sv);
    if (!offscreen && tt_probe_com_slots(owner_->acc_, {22})) {
        LONG x = 0, y = 0, w = 0, h = 0;
        HRESULT lhr = E_FAIL;
        { tt::AppCall app; lhr = owner_->acc_->accLocation(&x, &y, &w, &h, cid); }
        if (lhr == S_OK) {
            r.left = (double)x; r.top = (double)y; r.width = (double)w; r.height = (double)h;
        }
    }
    if (!tt_poke_copy(pRetVal, &r, sizeof r)) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI AccFragmentTearOff::GetEmbeddedFragmentRoots(SAFEARRAY **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    return S_OK;
}
HRESULT WINAPI AccFragmentTearOff::SetFocus()
{
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {21})) return E_FAIL;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = owner_->child_id_;
    tt::AppCall app;
    return owner_->acc_->accSelect(1 /* SELFLAG_TAKEFOCUS */, cid);
}
HRESULT WINAPI AccFragmentTearOff::get_FragmentRoot(IRawElementProviderFragmentRoot_ **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    IAccessible_uia_ *root_acc = nullptr;
    IOleWindow_uia_ *ow = nullptr;
    HRESULT qhr = uia_qi_local(owner_->acc_, IID_IOleWindow_, &ow);
    if (qhr == S_OK && ow) {
        tt::UnwindUndo ow_u(ow, uia_unwind_release);
        HWND h = nullptr;
        HRESULT hhr = E_FAIL;
        if (tt_probe_com_slots(ow, {3})) { tt::AppCall app; hhr = ow->GetWindow(&h); }
        ow_u.end();
        tt::com_release_safe(ow);
        if (hhr == S_OK && h && is_valid_hwnd(h)) {
            typedef HRESULT (WINAPI *aofw_t)(HWND, DWORD, const GUID *, void **);
            static void *s_aofw_;
            auto pAofw = (aofw_t)tt_cached_builtin(&s_aofw_, "oleacc", "AccessibleObjectFromWindow");
            if (pAofw) pAofw(h, (DWORD)-4 /* OBJID_CLIENT */, &IID_IAccessible_, (void **)&root_acc);
        }
    }
    tt::UnwindUndo ra_u(root_acc, uia_unwind_release);
    auto *rp = new (std::nothrow) UiaIAccessibleProvider(root_acc ? root_acc : owner_->acc_, 0);
    tt::UnwindUndo rp_u(static_cast<IUnknown *>(rp), uia_unwind_release);
    ra_u.end();
    tt::com_release_safe(root_acc);
    rp_u.end();
    if (!rp) return E_OUTOFMEMORY;
    IRawElementProviderFragmentRoot_ *fr = nullptr;
    HRESULT hr = rp->QueryInterface(IID_IRawElementProviderFragmentRoot_, (void **)&fr);
    rp->Release();
    if (hr == S_OK && !tt_poke_copy(pRetVal, &fr, sizeof fr)) {
        if (fr) fr->Release();
        return E_POINTER;
    }
    return hr;
}

HRESULT WINAPI AccFragmentRootTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AccFragmentRootTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AccFragmentRootTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI AccFragmentRootTearOff::ElementProviderFromPoint(double x, double y, IRawElementProviderFragment_ **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (!tt_probe_com_slots(owner_->acc_, {24})) return E_FAIL;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    VARIANT *vp = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
    if (!vp) return E_OUTOFMEMORY;
    tt_VariantInit(vp);
    tt::UnwindUndo v_u(vp, uia_unwind_var);
    HRESULT hr;
    { tt::AppCall app; hr = owner_->acc_->accHitTest(clamp_coord_long(x), clamp_coord_long(y), vp); }
    IRawElementProviderFragment_ *frag = nullptr;
    tt::UnwindUndo frag_u(nullptr, uia_unwind_release);
    if (hr == S_OK) {
        if (vp->vt == VT_DISPATCH && vp->pdispVal && tt_probe_com_slots(vp->pdispVal, {0})) {
            IAccessible_uia_ *a = nullptr;
            HRESULT qhr = uia_qi_local(vp->pdispVal, IID_IAccessible_, &a);
            if (qhr == S_OK && a) {
                tt::UnwindUndo a_u(a, uia_unwind_release);
                hr = wrap_acc_as_frag(a, 0, &frag);
                frag_u.held(frag);
                a_u.end();
                tt::com_release_safe(a);
            }
        } else if (vp->vt == VT_I4) {
            hr = wrap_acc_as_frag(owner_->acc_, vp->lVal, &frag);
            frag_u.held(frag);
        }
    }
    v_u.end();
    uia_unwind_var(vp);
    frag_u.end();
    if (hr >= 0 && frag && !tt_poke_copy(pRetVal, &frag, sizeof frag)) {
        tt::com_release_safe(frag);
        return E_POINTER;
    }
    return (hr >= 0) ? S_OK : hr;
}
HRESULT WINAPI AccFragmentRootTearOff::GetFocus(IRawElementProviderFragment_ **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof *pRetVal)) return E_POINTER;
    *pRetVal = nullptr;
    if (!owner_->acc_) return UIA_E_ELEMENTNOTAVAILABLE_;
    if (owner_->child_id_ != 0) return S_OK;
    if (!tt_probe_com_slots(owner_->acc_, {18})) return E_FAIL;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    VARIANT *vp = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
    if (!vp) return E_OUTOFMEMORY;
    tt_VariantInit(vp);
    tt::UnwindUndo v_u(vp, uia_unwind_var);
    HRESULT hr;
    { tt::AppCall app; hr = owner_->acc_->get_accFocus(vp); }
    if (hr < 0) {
        v_u.end();
        uia_unwind_var(vp);
        return wrap_acc_as_frag(owner_->acc_, 0, pRetVal);
    }
    IRawElementProviderFragment_ *frag = nullptr;
    tt::UnwindUndo frag_u(nullptr, uia_unwind_release);
    if (hr == S_OK) {
        if (vp->vt == VT_DISPATCH && vp->pdispVal && tt_probe_com_slots(vp->pdispVal, {0})) {
            IAccessible_uia_ *a = nullptr;
            HRESULT qhr = uia_qi_local(vp->pdispVal, IID_IAccessible_, &a);
            if (qhr == S_OK && a) {
                tt::UnwindUndo a_u(a, uia_unwind_release);
                if (a != owner_->acc_) {
                    hr = wrap_acc_as_frag(a, 0, &frag);
                    frag_u.held(frag);
                }
                a_u.end();
                tt::com_release_safe(a);
            }
        } else if (vp->vt == VT_I4 && vp->lVal != 0 && tt_probe_com_slots(owner_->acc_, {9})) {
            IDispatch *ch = nullptr;
            HRESULT chr;
            { tt::AppCall app; chr = owner_->acc_->get_accChild(*vp, &ch); }
            if (chr == S_OK && ch) {
                tt::UnwindUndo ch_u(ch, uia_unwind_release);
                if (tt_probe_com_slots(ch, {0})) {
                    IAccessible_uia_ *ca = nullptr;
                    HRESULT qhr = uia_qi_local(ch, IID_IAccessible_, &ca);
                    if (qhr == S_OK && ca) {
                        tt::UnwindUndo ca_u(ca, uia_unwind_release);
                        if (ca != owner_->acc_) {
                            hr = wrap_acc_as_frag(ca, 0, &frag);
                            frag_u.held(frag);
                        }
                        ca_u.end();
                        tt::com_release_safe(ca);
                    }
                }
                ch_u.end();
                tt::com_release_safe(ch);
            } else if (chr == S_FALSE) {
                hr = wrap_acc_as_frag(owner_->acc_, vp->lVal, &frag);
                frag_u.held(frag);
            }
        }
    }
    v_u.end();
    uia_unwind_var(vp);
    frag_u.end();
    if (hr >= 0 && frag && !tt_poke_copy(pRetVal, &frag, sizeof frag)) {
        tt::com_release_safe(frag);
        return E_POINTER;
    }
    return (hr >= 0) ? S_OK : hr;
}

HRESULT WINAPI AccWinEventTearOff::QueryInterface(const GUID &iid, void **out) { return owner_->QueryInterface(iid, out); }
ULONG WINAPI AccWinEventTearOff::AddRef() { return owner_->AddRef(); }
ULONG WINAPI AccWinEventTearOff::Release() { return owner_->Release(); }
HRESULT WINAPI AccWinEventTearOff::RespondToWinEvent(DWORD idWinEvent, HWND, LONG, LONG idChild, IProxyProviderWinEventSink_ *pSink)
{
    if (!pSink) return E_INVALIDARG;
    UiaSelfPin<UiaIAccessibleProvider> self_pin(owner_);
    if (idWinEvent == 0x0002u /* EVENT_SYSTEM_ALERT */) {
        if (!tt_probe_com_slots(pSink, {4})) return E_INVALIDARG;
        tt::AppCall app;
        return pSink->AddAutomationEvent(owner_, 20023 /* UIA_SystemAlertEventId */);
    }
    if (idWinEvent == 0x800Cu /* EVENT_OBJECT_NAMECHANGE */ && owner_->acc_) {
        if (!tt_probe_com_slots(pSink, {3})) return E_INVALIDARG;
        if (!tt_probe_com_slots(owner_->acc_, {10})) return S_OK;
        VARIANT cid = {}; cid.vt = VT_I4; cid.lVal = idChild;
        BSTR b = nullptr;
        HRESULT nhr = E_FAIL;
        { tt::AppCall app; nhr = owner_->acc_->get_accName(cid, &b); }
        if (nhr == S_OK && b) {
            VARIANT nv = {}; nv.vt = VT_BSTR; nv.bstrVal = b;
            tt::UnwindUndo b_undo(b, [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
            HRESULT hr;
            { tt::AppCall app; hr = pSink->AddAutomationPropertyChangedEvent(owner_, PROP_Name, nv); }
            b_undo.end();
            tt_VariantClear(&nv);
            return hr;
        }
    }
    if (idWinEvent == 0x8004u /* EVENT_OBJECT_REORDER */) {
        if (!tt_probe_com_slots(pSink, {5})) return E_INVALIDARG;
        tt::AppCall app;
        return pSink->AddStructureChangedEvent(owner_, 4 /* StructureChangeType_ChildrenInvalidated */, nullptr);
    }
    return S_OK;
}

} // namespace tt_uia
namespace {

/* Non-COMDAT helper so tt_peek_table relocations stay in .text when called from COMDAT class methods. */
static __attribute__((noinline, noipa, used, section(".text"))) bool uia_peek_wlen(const WCHAR *s, size_t *len)
{
    return tt_peek_len(s, len);
}

template <typename T>
static inline bool uia_poke(T *dst, const T &val)
{
    return tt_probe_poke_copy(dst, &val, sizeof(T));
}

/* ---- LRESULT token redeem helper ---- */

IRawElementProviderSimple_ *redeem_lres_token(LRESULT tok)
{
    if (tok <= 0) return nullptr;
    ProviderHolder *h = nullptr;
    UiaLresNode *found = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    UiaLresNode **pp = &g_lres_buckets[lres_bucket(tok)];
    while (*pp) {
        if ((*pp)->tok == tok) {
            found = *pp;
            *pp = found->next;
            h = found->holder;
            break;
        }
        pp = &(*pp)->next;
    }
    pthread_mutex_unlock(&g_uia_lock);
    delete found;
    if (!h) return nullptr;
    tt::CallRefs refs;
    refs.hold(h, uia_unwind_holder);
    IRawElementProviderSimple_ *p = h->prov;
    if (p && tt::com_addref_safe(p)) {
        refs.hold(p, uia_unwind_release);
        refs.undo(h);
        refs.give(p);
        return p; /* ownership of ref transferred to caller */
    }
    refs.undo(h);
    return nullptr;
}

IRawElementProviderSimple_ *query_hwnd_server_provider(HWND hwnd)
{
    typedef LRESULT (WINAPI *smto_t)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, DWORD_PTR *);
    static void *s_;
    auto pSmto = (smto_t)tt_cached_builtin(&s_, "user32", "SendMessageTimeoutW");
    if (!pSmto || hwnd == get_desktop_hwnd()) return nullptr;
    tt::GuestScratch<DWORD_PTR> lres;
    if (!lres) return nullptr;
    tt::UnwindUndo lres_undo(lres.heap ? (void *)lres.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    *lres.get() = 0;
    LRESULT ok = pSmto(hwnd, 0x003Du /* WM_GETOBJECT */, 0, UiaRootObjectId_, 0x2u /* SMTO_ABORTIFHUNG */, 1000, lres.get());
    LRESULT lr = ok ? (LRESULT)*lres.get() : 0;
    lres_undo.end();
    if (ok && lr > 0) return redeem_lres_token(lr);
    return nullptr;
}

/* ---- Property retrieval & Condition evaluation ---- */

HRESULT get_provider_property(IRawElementProviderSimple_ *prov, HWND fallback_hwnd, int prop_id, VARIANT *out)
{
    tt_VariantInit(out);
    if (prov && tt_probe_com_iface(prov, 7, true)) {
        HRESULT hr;
        { tt::AppCall app; hr = prov->GetPropertyValue(prop_id, out); }
        if (hr < 0) return hr;
        if (out->vt != VT_EMPTY) return S_OK;
        /* Fallback to host provider if this provider didn't supply the property */
        IRawElementProviderSimple_ *host = nullptr;
        HRESULT hhr = E_FAIL;
        { tt::AppCall app; hhr = prov->get_HostRawElementProvider(&host); }
        if (hhr == S_OK && host) {
            tt::UnwindUndo host_u(host, uia_unwind_release);
            if (tt_probe_com_iface(host, 7, true)) {
                VARIANT *hv = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
                if (!hv) {
                    host_u.end();
                    tt::com_release_safe(host);
                    return E_OUTOFMEMORY;
                }
                tt_VariantInit(hv);
                tt::UnwindUndo hv_u(hv, uia_unwind_var);
                { tt::AppCall app; hr = host->GetPropertyValue(prop_id, hv); }
                host_u.end();
                tt::com_release_safe(host);
                hv_u.end();
                if (hr == S_OK && hv->vt != VT_EMPTY) {
                    if (!tt_poke_copy(out, hv, sizeof(VARIANT))) {
                        uia_unwind_var(hv);
                        return E_POINTER;
                    }
                    tt_heap_free(hv);
                    return S_OK;
                }
                uia_unwind_var(hv);
            } else {
                host_u.end();
                tt::com_release_safe(host);
            }
        }
    }
    if (fallback_hwnd && is_valid_hwnd(fallback_hwnd)) {
        UiaHwndHostProvider *hp = new (std::nothrow) UiaHwndHostProvider(fallback_hwnd);
        if (!hp) return E_OUTOFMEMORY;
        HRESULT hr = hp->GetPropertyValue(prop_id, out);
        hp->Release();
        return hr;
    }
    return S_OK;
}

bool compare_bstr(BSTR actual, BSTR expected, int flags)
{
    auto read_b = [](BSTR b, tt::TryBuf &tb, size_t *out_n) -> bool {
        *out_n = 0;
        if (!b) return true;
        size_t n = 0;
        if (!tt_peek_len(b, &n)) return false;
        WCHAR chunk[1024];
        size_t off = 0;
        while (off < n) {
            size_t take = (n - off) < 1024 ? (n - off) : 1024;
            if (!tt_peek_copy(chunk, b + off, take * sizeof(WCHAR)) || !tb.append(chunk, take * sizeof(WCHAR)))
                return false;
            off += take;
        }
        *out_n = n;
        return true;
    };
    tt::TryBuf ab, eb;
    size_t alen = 0, elen = 0;
    if (!read_b(actual, ab, &alen) || !read_b(expected, eb, &elen))
        return false;
    const char16_t *as = reinterpret_cast<const char16_t *>(ab.data());
    const char16_t *es = reinterpret_cast<const char16_t *>(eb.data());
    auto lower = [](char16_t c) -> char16_t { return (c >= 'A' && c <= 'Z') ? (char16_t)(c + 32) : c; };
    const bool icase = (flags & PCF_IgnoreCase) != 0;
    if (flags & PCF_MatchSubstring) {
        if (elen == 0) return true;
        if (elen > alen) return false;
        for (size_t i = 0; i + elen <= alen; ++i) {
            bool match = true;
            for (size_t j = 0; j < elen; ++j) {
                char16_t ca = icase ? lower(as[i + j]) : as[i + j];
                char16_t ce = icase ? lower(es[j]) : es[j];
                if (ca != ce) { match = false; break; }
            }
            if (match) return true;
        }
        return false;
    }
    if (alen != elen) return false;
    for (size_t i = 0; i < alen; ++i) {
        char16_t ca = icase ? lower(as[i]) : as[i];
        char16_t ce = icase ? lower(es[i]) : es[i];
        if (ca != ce) return false;
    }
    return true;
}

bool compare_int_safearrays(SAFEARRAY *a, SAFEARRAY *b)
{
    if (!a || !b) return a == b;
    size_t na = 0, nb = 0, ba = 0, bb = 0;
    if (!sa_validate_1d(a, sizeof(int), VT_I4, false, &na, &ba) ||
        !sa_validate_1d(b, sizeof(int), VT_I4, false, &nb, &bb))
        return false;
    if (na != nb) return false;
    if (na == 0) return true;
    int *da = nullptr, *db = nullptr;
    if (sa_access(a, (void **)&da) < 0) return false;
    if (sa_access(b, (void **)&db) < 0) { sa_unaccess(a); return false; }
    bool eq = (da && db && memcmp(da, db, ba) == 0);
    sa_unaccess(b);
    sa_unaccess(a);
    return eq;
}

bool variant_matches_condition(const VARIANT &actual, const VARIANT &expected, int flags)
{
    if (actual.vt == VT_EMPTY && expected.vt == VT_EMPTY) return true;
    if (actual.vt == VT_BSTR && expected.vt == VT_BSTR)
        return compare_bstr(actual.bstrVal, expected.bstrVal, flags);
    if (actual.vt == VT_BOOL && expected.vt == VT_BOOL)
        return (actual.boolVal != 0) == (expected.boolVal != 0);
    if ((actual.vt == VT_I4 || actual.vt == VT_INT || actual.vt == VT_UI4) &&
        (expected.vt == VT_I4 || expected.vt == VT_INT || expected.vt == VT_UI4))
        return actual.lVal == expected.lVal;
    if (actual.vt == VT_R8 && expected.vt == VT_R8)
        return actual.dblVal == expected.dblVal;
    if (actual.vt == (VT_ARRAY | VT_I4) && expected.vt == (VT_ARRAY | VT_I4))
        return compare_int_safearrays(actual.parray, expected.parray);
    return false;
}

bool eval_condition(void *huianode, const UiaCondition_ *cond, int depth)
{
    if (!cond) return true;
    if (tt_stack_ends(65536) || !tt_mem_readable(cond, sizeof(UiaCondition_))) return false;
    int type = 0;
    memcpy(&type, &cond->ConditionType, sizeof type);
    switch (type) {
    case Cond_True: return true;
    case Cond_False: return false;
    case Cond_Property: {
        if (!tt_mem_readable(cond, sizeof(UiaPropertyCondition_))) return false;
        UiaPropertyCondition_ pc = {};
        memcpy(&pc, cond, sizeof pc);
        VARIANT actual = {};
        if (tt_UiaGetPropertyValue(huianode, pc.PropertyId, &actual) < 0) return false;
        bool ok = variant_matches_condition(actual, pc.Value, pc.Flags);
        tt_VariantClear(&actual);
        return ok;
    }
    case Cond_And:
    case Cond_Or: {
        if (!tt_mem_readable(cond, sizeof(UiaAndOrCondition_))) return false;
        UiaAndOrCondition_ ac = {};
        memcpy(&ac, cond, sizeof ac);
        if (ac.cConditions <= 0) return (type == Cond_And);
        size_t bytes = 0;
        if (!ac.ppConditions || __builtin_mul_overflow((size_t)ac.cConditions, sizeof(UiaCondition_ *), &bytes) ||
            !tt_mem_readable(ac.ppConditions, bytes))
            return false;
        auto *cb = new (std::nothrow) tt::TryBuf();
        if (!cb) return false;
        tt::UnwindUndo cb_u(cb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        UiaCondition_ *chunk[32];
        size_t n = (size_t)ac.cConditions, off = 0;
        while (off < n) {
            size_t take = (n - off) < 32 ? (n - off) : 32;
            if (!tt_peek_copy(chunk, ac.ppConditions + off, take * sizeof(UiaCondition_ *)) ||
                !cb->append(chunk, take * sizeof(UiaCondition_ *))) {
                cb_u.end();
                delete cb;
                return false;
            }
            off += take;
        }
        auto *children = reinterpret_cast<UiaCondition_ *const *>(cb->data());
        bool res = (type == Cond_And);
        for (size_t i = 0; i < n; ++i) {
            bool r = eval_condition(huianode, children[i], depth + 1);
            if (type == Cond_And && !r) { res = false; break; }
            if (type == Cond_Or && r) { res = true; break; }
        }
        cb_u.end();
        delete cb;
        return res;
    }
    case Cond_Not: {
        if (!tt_mem_readable(cond, sizeof(UiaNotCondition_))) return false;
        UiaNotCondition_ nc = {};
        memcpy(&nc, cond, sizeof nc);
        return !eval_condition(huianode, nc.pConditions, depth + 1);
    }
    default:
        return false;
    }
}

static void uia_unwind_node_release(void *p)
{
    if (p && !tt_unwind_ending) tt_UiaNodeRelease(p);
}

/* Navigate one step from a HUIANODE, returning a newly AddRef'd HUIANODE or nullptr */
static void *try_frag_nav(IRawElementProviderSimple_ *p, int dir, HWND parent_hwnd, int parent_layer)
{
    if (!tt_probe_com_slots(p, {0})) return nullptr;
    IRawElementProviderFragment_ *frag = nullptr;
    HRESULT qhr = uia_qi_local(p, IID_IRawElementProviderFragment_, &frag);
    if (qhr != S_OK || !frag) return nullptr;
    tt::UnwindUndo frag_undo(frag, uia_unwind_release);
    if (!tt_probe_com_slots(frag, {3})) {
        frag_undo.end();
        tt::com_release_safe(frag);
        return nullptr;
    }
    IRawElementProviderFragment_ *next_frag = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = frag->Navigate(dir, &next_frag); }
    tt::UnwindUndo nf_undo((hr == S_OK && next_frag) ? (void *)next_frag : nullptr, uia_unwind_release);
    frag_undo.end();
    tt::com_release_safe(frag);
    if (hr != S_OK || !tt_probe_com_slots(next_frag, {0})) {
        nf_undo.end();
        if (hr == S_OK) tt::com_release_safe(next_frag);
        return nullptr;
    }
    IRawElementProviderSimple_ *next_simple = nullptr;
    hr = uia_qi_local(next_frag, IID_IRawElementProviderSimple_, &next_simple);
    tt::UnwindUndo ns_undo((hr == S_OK && next_simple) ? (void *)next_simple : nullptr, uia_unwind_release);
    nf_undo.end();
    tt::com_release_safe(next_frag);
    if (hr != S_OK || !next_simple) { ns_undo.end(); return nullptr; }
    void *out_node = nullptr;
    tt_UiaNodeFromProvider(next_simple, &out_node);
    tt::UnwindUndo out_undo(out_node, uia_unwind_node_release);
    ns_undo.end();
    tt::com_release_safe(next_simple);
    out_undo.end();
    if (out_node && parent_hwnd && parent_layer >= 0) {
        UiaNode *un = static_cast<UiaNode *>(out_node);
        pthread_mutex_lock(&g_uia_lock);
        un->nav_parent_hwnd = parent_hwnd;
        un->nav_parent_layer = parent_layer;
        pthread_mutex_unlock(&g_uia_lock);
    }
    return out_node;
}

struct UiaNodeKey {
    uintptr_t prov;
    uintptr_t hwnd;
    bool operator==(const UiaNodeKey &o) const { return prov == o.prov && hwnd == o.hwnd; }
};
struct UiaNodeKeyHash {
    size_t operator()(const UiaNodeKey &k) const { return (size_t)(k.prov ^ (k.hwnd * 0x9e3779b9u)); }
};
static UiaNodeKey uia_node_key(void *h)
{
    UiaNode *u = acquire_node(h);
    if (!u) return { 0, 0 };
    pthread_mutex_lock(&g_uia_lock);
    uintptr_t prov = (!u->prov_is_base_hwnd && u->prov_holder) ? (uintptr_t)u->prov_holder->prov : 0;
    UiaNodeKey k{ prov, prov ? 0 : (uintptr_t)u->hwnd };
    pthread_mutex_unlock(&g_uia_lock);
    tt_UiaNodeRelease(u);
    return k;
}

void *navigate_one_step(void *huianode, int dir)
{
    UiaNode *node = acquire_node(huianode);
    if (!node) return nullptr;
    IRawElementProviderSimple_ *prov = nullptr, *nc_p = nullptr, *hw_p = nullptr;
    HWND hwnd = nullptr, parent_hwnd = nullptr;
    int parent_layer = -1;
    bool disc = false;
    snapshot_node_provider(node, &prov, &hwnd, &disc);
    snapshot_node_extra_providers(node, &nc_p, &hw_p, &parent_hwnd, &parent_layer);
    bool prov_is_hw = node->prov_is_base_hwnd;
    node->Release();
    if (disc) {
        tt::com_release_safe(prov);
        tt::com_release_safe(nc_p);
        tt::com_release_safe(hw_p);
        return nullptr;
    }

    void *res = nullptr;
    if ((dir == Nav_FirstChild || dir == Nav_LastChild) && (hw_p || nc_p)) {
        tt::UnwindUndo prov_u(prov, uia_unwind_release);
        tt::UnwindUndo nc_u(nc_p, uia_unwind_release);
        tt::UnwindUndo hw_u(hw_p, uia_unwind_release);
        IRawElementProviderSimple_ *layers[3] = {
            hw_p ? hw_p : (prov_is_hw ? prov : nullptr),
            nc_p,
            prov_is_hw ? nullptr : prov
        };
        if (dir == Nav_FirstChild) {
            for (int L = 0; L < 3 && !res; ++L) res = try_frag_nav(layers[L], Nav_FirstChild, hwnd, L);
        } else {
            for (int L = 2; L >= 0 && !res; --L) res = try_frag_nav(layers[L], Nav_LastChild, hwnd, L);
        }
        tt::UnwindUndo res_u(res, uia_unwind_node_release);
        hw_u.end(); tt::com_release_safe(hw_p);
        nc_u.end(); tt::com_release_safe(nc_p);
        prov_u.end(); tt::com_release_safe(prov);
        res_u.end();
        if (res) return res;
    } else {
        {
            tt::UnwindUndo prov_u(prov, uia_unwind_release);
            tt::UnwindUndo nc_u(nc_p, uia_unwind_release);
            tt::UnwindUndo hw_u(hw_p, uia_unwind_release);
            res = try_frag_nav(prov, dir, (dir == Nav_NextSibling || dir == Nav_PreviousSibling) ? parent_hwnd : nullptr,
                               (dir == Nav_NextSibling || dir == Nav_PreviousSibling) ? parent_layer : -1);
            tt::UnwindUndo res_u(res, uia_unwind_node_release);
            hw_u.end(); tt::com_release_safe(hw_p);
            nc_u.end(); tt::com_release_safe(nc_p);
            prov_u.end(); tt::com_release_safe(prov);
            res_u.end();
        }
        if (res) return res;

        /* Cross multi-provider sibling layer boundary (Hwnd -> Nonclient -> Main, or reverse) */
        if ((dir == Nav_NextSibling || dir == Nav_PreviousSibling) && parent_hwnd && parent_layer >= 0 && is_valid_hwnd(parent_hwnd)) {
            int step = (dir == Nav_NextSibling) ? 1 : -1;
            int child_dir = (dir == Nav_NextSibling) ? Nav_FirstChild : Nav_LastChild;
            for (int L = parent_layer + step; L >= 0 && L <= 2 && !res; L += step) {
                IRawElementProviderSimple_ *lp = nullptr;
                if (L == 0) lp = invoke_provider_callback(parent_hwnd, 0 /* ProviderType_BaseHwnd */);
                else if (L == 1) lp = invoke_provider_callback(parent_hwnd, 2 /* ProviderType_NonClientArea */);
                else {
                    lp = query_hwnd_server_provider(parent_hwnd);
                    if (!lp) lp = invoke_provider_callback(parent_hwnd, 1 /* ProviderType_Proxy */);
                }
                if (lp) {
                    tt::UnwindUndo lp_u(lp, uia_unwind_release);
                    res = try_frag_nav(lp, child_dir, parent_hwnd, L);
                    tt::UnwindUndo res_u(res, uia_unwind_node_release);
                    lp_u.end();
                    tt::com_release_safe(lp);
                    res_u.end();
                }
            }
            if (res) return res;
        }
    }

    /* Fallback to HWND tree if we have an HWND */
    if (hwnd && is_valid_hwnd(hwnd)) {
        UiaHwndHostProvider *hp = new (std::nothrow) UiaHwndHostProvider(hwnd);
        if (!hp) return nullptr;
        IRawElementProviderFragment_ *hfrag = nullptr;
        void *out_node = nullptr;
        if (hp->QueryInterface(IID_IRawElementProviderFragment_, (void **)&hfrag) == S_OK && hfrag) {
            IRawElementProviderFragment_ *next_f = nullptr;
            if (hfrag->Navigate(dir, &next_f) == S_OK && next_f) {
                IRawElementProviderSimple_ *ns = nullptr;
                if (uia_qi_local(next_f, IID_IRawElementProviderSimple_, &ns) == S_OK && ns) {
                    tt_UiaNodeFromProvider(ns, &out_node);
                    ns->Release();
                }
                next_f->Release();
            }
            hfrag->Release();
        }
        hp->Release();
        return out_node;
    }
    return nullptr;
}

/* Build a 2D SAFEARRAY [1][1 + props.size()] and tree_struct L"P)" for a single node */
HRESULT build_single_node_cache(void *hnode, const std::vector<int> &props, SAFEARRAY **out_req, BSTR *tree_struct)
{
    SAFEARRAYBOUND bounds[2];
    bounds[0].cElements = 1;
    bounds[0].lLbound = 0;
    bounds[1].cElements = (ULONG)(1 + props.size());
    bounds[1].lLbound = 0;

    SAFEARRAY *sa = sa_create(VT_VARIANT, 2, bounds);
    if (!sa) return E_OUTOFMEMORY;
    tt::UnwindUndo sa_u(sa, [](void *p) { sa_destroy(static_cast<SAFEARRAY *>(p)); });

    VARIANT v = {};
    v.vt = VT_UNKNOWN;
    v.punkVal = static_cast<tt::IUnknown *>(hnode);
    LONG idx[2] = { 0, 0 };
    HRESULT hr = sa_put_elem(sa, idx, &v);
    if (hr < 0) { sa_u.end(); sa_destroy(sa); return hr; }

    for (size_t i = 0; i < props.size(); ++i) {
        VARIANT pv = {};
        tt_VariantInit(&pv);
        tt_UiaGetPropertyValue(hnode, props[i], &pv);
        idx[0] = 0;
        idx[1] = (LONG)(1 + i);
        hr = sa_put_elem(sa, idx, &pv);
        tt_VariantClear(&pv);
        if (hr < 0) { sa_u.end(); sa_destroy(sa); return hr; }
    }

    BSTR ts = bstr_lit(u"P)");
    if (!ts) { sa_u.end(); sa_destroy(sa); return E_OUTOFMEMORY; }
    sa_u.end();
    if (!out_req || !tree_struct ||
        !tt_mem_writable(out_req, sizeof *out_req) || !tt_mem_writable(tree_struct, sizeof *tree_struct) ||
        !uia_poke(tree_struct, ts)) {
        sa_destroy(sa);
        tt_SysFreeString(ts);
        return E_POINTER;
    }
    if (!uia_poke(out_req, sa)) {
        BSTR zb = nullptr;
        uia_poke(tree_struct, zb);
        sa_destroy(sa);
        tt_SysFreeString(ts);
        return E_POINTER;
    }
    return S_OK;
}

/* Build a 2D SAFEARRAY [N][1 + props.size()] and matching tree_struct respecting TreeScope */
struct ScopedCacheNodeKey {
    uintptr_t prov;
    uintptr_t hwnd;
    bool operator==(const ScopedCacheNodeKey &o) const { return prov == o.prov && hwnd == o.hwnd; }
};
struct ScopedCacheNodeKeyHash {
    size_t operator()(const ScopedCacheNodeKey &k) const { return (size_t)(k.prov ^ (k.hwnd * 0x9e3779b9u)); }
};
struct ScopedCacheState {
    std::vector<void *> nodes;
    std::u16string ts;
    std::unordered_set<ScopedCacheNodeKey, ScopedCacheNodeKeyHash> seen;
    SAFEARRAY *sa = nullptr;
};
static void drop_scoped_cache_state(ScopedCacheState *st)
{
    if (st->sa) { SAFEARRAY *s = st->sa; st->sa = nullptr; sa_destroy(s); }
    for (size_t i = 0; i < st->nodes.size(); ++i) {
        void *m = st->nodes[i];
        if (!m) continue;
        st->nodes[i] = nullptr;
        tt_UiaNodeRelease(m);
    }
}

HRESULT build_scoped_cache(void *root, int scope, const UiaCondition_ *view_cond,
                           const std::vector<int> &props, SAFEARRAY **out_req, BSTR *tree_struct)
{
    if (scope == 0 || scope == Scope_Element)
        return build_single_node_cache(root, props, out_req, tree_struct);

    tt::Box<ScopedCacheState, drop_scoped_cache_state> st;
    if (!st) return E_OUTOFMEMORY;
    int visited = 0;
    auto read_node_key = [](UiaNode *u) -> ScopedCacheNodeKey {
        pthread_mutex_lock(&g_uia_lock);
        ScopedCacheNodeKey k{ u->prov_holder ? (uintptr_t)u->prov_holder->prov : 0, (uintptr_t)u->hwnd };
        pthread_mutex_unlock(&g_uia_lock);
        return k;
    };
    auto node_key = [&](void *h) -> ScopedCacheNodeKey {
        UiaNode *u = acquire_node(h);
        if (!u) return { 0, 0 };
        ScopedCacheNodeKey k = read_node_key(u);
        tt_UiaNodeRelease(u);
        return k;
    };

    bool oom = false;
    auto walk = [&](auto &&self, void *cur, int depth) -> void {
        if (oom || tt_stack_ends(65536)) return;
        UiaNode *n = acquire_node(cur);
        if (!n) return;
        tt::UnwindUndo n_u(n, uia_unwind_node);
        ScopedCacheNodeKey key = read_node_key(n);
        if (key.prov || key.hwnd) {
            if (st->seen.count(key)) {
                n_u.end();
                tt_UiaNodeRelease(n);
                return;
            }
            if (!tt::try_hash_insert_probe(st->seen)) {
                oom = true;
                n_u.end();
                tt_UiaNodeRelease(n);
                return;
            }
            st->seen.insert(key);
        }
        ++visited;

        bool want_self = (depth == 0) ? ((scope & Scope_Element) != 0)
                                      : ((depth == 1 && (scope & Scope_Children)) || (depth >= 1 && (scope & Scope_Descendants)));
        bool self_ok = want_self && (depth == 0 || !view_cond || eval_condition(cur, view_cond, 0));
        bool want_kids = (depth == 0) ? ((scope & (Scope_Children | Scope_Descendants)) != 0)
                                      : ((scope & Scope_Descendants) != 0);

        if (self_ok) {
            if (!tt::try_vec_grow(st->nodes, st->nodes.size() + 1) ||
                !tt::try_str_reserve(st->ts, st->ts.size() + 2)) {
                oom = true;
                n_u.end();
                tt_UiaNodeRelease(n);
                return;
            }
            st->nodes.push_back(n);
            n_u.end();
            st->ts.push_back(u'P');
        } else {
            n_u.end();
            tt_UiaNodeRelease(n);
        }
        if (want_kids) {
            size_t before = st->nodes.size();
            size_t ts_mark = st->ts.size();
            void *ch = navigate_one_step(cur, Nav_FirstChild);
            tt::UnwindUndo ch_u(ch, uia_unwind_node);
            while (ch) {
                ScopedCacheNodeKey ck = node_key(ch);
                if ((ck.prov || ck.hwnd) && st->seen.count(ck)) {
                    ch_u.end();
                    tt_UiaNodeRelease(ch);
                    ch = nullptr;
                    break;
                }
                self(self, ch, depth + 1);
                if (oom) break;
                void *nx = navigate_one_step(ch, Nav_NextSibling);
                void *old = ch;
                ch = nx;
                ch_u.held(ch);
                tt_UiaNodeRelease(old);
            }
            if (ch) { ch_u.end(); tt_UiaNodeRelease(ch); }
            else ch_u.end();
            if (oom) return;
            if (st->nodes.size() > before) {
                if (!tt::try_str_reserve(st->ts, st->ts.size() + 3)) { oom = true; return; }
                st->ts.insert(ts_mark, 1, u'(');
                st->ts.push_back(u')');
            }
        }
        if (self_ok) {
            if (!tt::try_str_reserve(st->ts, st->ts.size() + 1)) { oom = true; return; }
            st->ts.push_back(u')');
        }
    };
    walk(walk, root, 0);
    if (oom) return E_OUTOFMEMORY;

    if (st->nodes.empty()) {
        BSTR empty_bstr = bstr_lit(u"");
        if (!empty_bstr) return E_OUTOFMEMORY;
        SAFEARRAY *z = nullptr;
        if (!out_req || !tree_struct ||
            !tt_mem_writable(out_req, sizeof *out_req) || !tt_mem_writable(tree_struct, sizeof *tree_struct) ||
            !uia_poke(out_req, z) || !uia_poke(tree_struct, empty_bstr)) {
            tt_SysFreeString(empty_bstr);
            return E_POINTER;
        }
        return S_OK;
    }

    SAFEARRAYBOUND bounds[2];
    bounds[0].cElements = (ULONG)st->nodes.size();
    bounds[0].lLbound = 0;
    bounds[1].cElements = (ULONG)(1 + props.size());
    bounds[1].lLbound = 0;

    SAFEARRAY *sa = sa_create(VT_VARIANT, 2, bounds);
    if (!sa) return E_OUTOFMEMORY;
    st->sa = sa;

    HRESULT hr = S_OK;
    for (ULONG r = 0; r < (ULONG)st->nodes.size() && hr == S_OK; ++r) {
        VARIANT v = {};
        v.vt = VT_UNKNOWN;
        v.punkVal = static_cast<tt::IUnknown *>(st->nodes[r]);
        LONG idx[2] = { (LONG)r, 0 };
        hr = sa_put_elem(sa, idx, &v);
        for (size_t i = 0; i < props.size() && hr == S_OK; ++i) {
            VARIANT pv = {};
            tt_VariantInit(&pv);
            tt_UiaGetPropertyValue(st->nodes[r], props[i], &pv);
            idx[0] = (LONG)r;
            idx[1] = (LONG)(1 + i);
            hr = sa_put_elem(sa, idx, &pv);
            tt_VariantClear(&pv);
        }
    }
    for (size_t i = 0; i < st->nodes.size(); ++i) {
        void *m = st->nodes[i];
        if (!m) continue;
        st->nodes[i] = nullptr;
        tt_UiaNodeRelease(m);
    }
    if (hr < 0) return hr;

    BSTR ts_bstr = tt_alloc_bstr(st->ts);
    if (!ts_bstr) return E_OUTOFMEMORY;
    st->sa = nullptr;
    if (!out_req || !tree_struct ||
        !tt_mem_writable(out_req, sizeof *out_req) || !tt_mem_writable(tree_struct, sizeof *tree_struct) ||
        !uia_poke(tree_struct, ts_bstr)) {
        sa_destroy(sa);
        tt_SysFreeString(ts_bstr);
        return E_POINTER;
    }
    if (!uia_poke(out_req, sa)) {
        BSTR zb = nullptr;
        uia_poke(tree_struct, zb);
        sa_destroy(sa);
        tt_SysFreeString(ts_bstr);
        return E_POINTER;
    }
    return S_OK;
}

/* ---- Event dispatch helper (invokes callbacks OUTSIDE all locks) ---- */

static IUIAutomationElement_ *make_com_element_from_node(void *hnode, bool is_v8 = false);

bool query_provider_runtime_id(IRawElementProviderSimple_ *prov, std::vector<int> &out)
{
    out.clear();
    bool ok = true;
    if (!tt_probe_com_slots(prov, {0})) return true;
    IRawElementProviderFragment_ *frag = nullptr;
    HRESULT qhr = uia_qi_local(prov, IID_IRawElementProviderFragment_, &frag);
    if (qhr == S_OK && frag) {
        tt::UnwindUndo frag_undo(frag, uia_unwind_release);
        if (tt_probe_com_slots(frag, {4})) {
            SAFEARRAY *sa = nullptr;
            HRESULT rhr = E_FAIL;
            { tt::AppCall app; rhr = frag->GetRuntimeId(&sa); }
            if (rhr == S_OK && sa) {
                size_t cnt = 0, bytes = 0;
                if (sa_validate_1d(sa, sizeof(int), VT_I4, false, &cnt, &bytes) && cnt > 0) {
                    int *d = nullptr;
                    if (sa_access(sa, (void **)&d) == S_OK && d && tt_mem_readable(d, bytes)) {
                        if (tt::try_vec_grow(out, cnt)) {
                            out.resize(cnt);
                            if (!tt_peek_copy(out.data(), d, bytes)) out.clear();
                        } else {
                            ok = false;
                        }
                        sa_unaccess(sa);
                    } else if (d) {
                        sa_unaccess(sa);
                    }
                }
                sa_destroy(sa);
            }
        }
        frag_undo.end();
        tt::com_release_safe(frag);
    }
    return ok;
}

struct DispatchCleanup {
    std::vector<UiaEventSub *> targets;
    size_t next = 0;
    void *sender_node = nullptr;
    IUIAutomationElement_ *cur_el = nullptr;
    IUIAutomationTextRange_ *cur_tr = nullptr;
    SAFEARRAY *cur_sa = nullptr;
    BSTR cur_bstr = nullptr;
    VARIANT cur_var = {};
    bool has_var = false;
};

static void uia_cleanup_dispatch(void *p)
{
    auto *ds = static_cast<DispatchCleanup *>(p);
    if (!ds) return;
    if (ds->cur_tr) { auto *x = ds->cur_tr; ds->cur_tr = nullptr; x->Release(); }
    if (ds->cur_el) { auto *x = ds->cur_el; ds->cur_el = nullptr; x->Release(); }
    if (ds->cur_sa) { auto *x = ds->cur_sa; ds->cur_sa = nullptr; sa_destroy(x); }
    if (ds->cur_bstr) { auto x = ds->cur_bstr; ds->cur_bstr = nullptr; tt_SysFreeString(x); }
    if (ds->has_var) { ds->has_var = false; tt_VariantClear(&ds->cur_var); }
    for (size_t i = ds->next; i < ds->targets.size(); ++i) {
        ds->next = i + 1;
        ds->targets[i]->release();
    }
    if (ds->sender_node) { void *sn = ds->sender_node; ds->sender_node = nullptr; tt_UiaNodeRelease(sn); }
    delete ds;
}

struct UiaDispatchExtra {
    int te_change_type = 0;
    SAFEARRAY *te_text_change = nullptr;
    UiaChangeInfo_ *chg_ptr = nullptr;
    int chg_count = 0;
    int notif_kind = 0;
    int notif_proc = 0;
    BSTR notif_disp = nullptr;
    BSTR notif_act = nullptr;
    int kind = EvArgs_Simple;
};

void dispatch_uia_event(IRawElementProviderSimple_ *provider, int event_id, int prop_id,
                        UiaEventArgs_ *args, const VARIANT *new_prop_val,
                        int struct_change_type, const int *rt_ids, int rt_len,
                        ITextRangeProvider_ *active_tr = nullptr,
                        const UiaDispatchExtra *extra = nullptr)
{
    if (__atomic_load_n(&g_event_listener_count, __ATOMIC_ACQUIRE) <= 0) return;

    const int args_type = extra ? extra->kind : EvArgs_Simple;
    const int raised_te_type = (args_type == EvArgs_TextEditTextChanged) ? extra->te_change_type : 0;
    SAFEARRAY *const te_text_change = (args_type == EvArgs_TextEditTextChanged) ? extra->te_text_change : nullptr;
    UiaChangeInfo_ *const chg_ptr = (args_type == EvArgs_Changes) ? extra->chg_ptr : nullptr;
    const int chg_count = (args_type == EvArgs_Changes) ? extra->chg_count : 0;
    const int notif_kind = (args_type == EvArgs_Notification) ? extra->notif_kind : 0;
    const int notif_proc = (args_type == EvArgs_Notification) ? extra->notif_proc : 0;
    BSTR const notif_disp = (args_type == EvArgs_Notification) ? extra->notif_disp : nullptr;
    BSTR const notif_act = (args_type == EvArgs_Notification) ? extra->notif_act : nullptr;

    /* Precompute provider HWND, RuntimeId & ancestor chain OUTSIDE g_uia_lock (never call user32/COM under lock) */
    HWND desktop_hwnd = get_desktop_hwnd();
    HWND prov_hwnd = nullptr;
    struct DispatchPre {
        std::vector<HWND> prov_ancestors;
        std::vector<int> prov_rt_id;
        tt::TryBuf raised_change_tb;
    };
    auto *pre = new (std::nothrow) DispatchPre();
    if (!pre) return;
    tt::UnwindUndo pre_undo(pre, [](void *p) { delete static_cast<DispatchPre *>(p); });
    if (provider && tt_probe_com_iface(provider, 7, true)) {
        VARIANT hv = {};
        HRESULT ghr = E_FAIL;
        { tt::AppCall app; ghr = provider->GetPropertyValue(PROP_NativeWindowHandle, &hv); }
        if (ghr == S_OK) {
            if (hv.vt == VT_I4 && hv.lVal) prov_hwnd = (HWND)(uintptr_t)(uint32_t)hv.lVal;
            tt_VariantClear(&hv);
        }
        if (!prov_hwnd) {
            IRawElementProviderSimple_ *host = nullptr;
            HRESULT hhr = E_FAIL;
            { tt::AppCall app; hhr = provider->get_HostRawElementProvider(&host); }
            if (hhr == S_OK && host) {
                tt::UnwindUndo host_undo(host, uia_unwind_release);
                if (tt_probe_com_iface(host, 7, true)) {
                    VARIANT hhv = {};
                    { tt::AppCall app; ghr = host->GetPropertyValue(PROP_NativeWindowHandle, &hhv); }
                    if (ghr == S_OK) {
                        if (hhv.vt == VT_I4 && hhv.lVal) prov_hwnd = (HWND)(uintptr_t)(uint32_t)hhv.lVal;
                        tt_VariantClear(&hhv);
                    }
                }
                host_undo.end();
                tt::com_release_safe(host);
            }
        }
        query_provider_runtime_id(provider, pre->prov_rt_id);
        HWND walk = prov_hwnd;
        while (walk && std::find(pre->prov_ancestors.begin(), pre->prov_ancestors.end(), walk) == pre->prov_ancestors.end()) {
            if (!tt::try_vec_grow(pre->prov_ancestors, pre->prov_ancestors.size() + 1u)) break;
            pre->prov_ancestors.push_back(walk);
            walk = get_parent_hwnd(walk);
        }
    }

    /* Pre-copy change IDs outside g_uia_lock so no guest pointer is read under lock. */
    if (event_id == EVT_Changes && args_type == EvArgs_Changes) {
        if (chg_ptr && chg_count > 0) {
            for (int i = 0; i < chg_count; ++i) {
                int id = 0;
                if (!tt_peek_copy(&id, &chg_ptr[i].uiaId, sizeof id)) break;
                if (!pre->raised_change_tb.append(&id, sizeof id)) break;
            }
        }
    }
    const int *raised_change_ptr = reinterpret_cast<const int *>(pre->raised_change_tb.data());
    size_t raised_change_n = pre->raised_change_tb.size() / sizeof(int);

    std::vector<UiaEventSub *> targets;
    pthread_mutex_lock(&g_uia_lock);
    for (const auto &kv : g_events) {
        UiaEventSub *sub = kv.second;
        if (!sub || sub->event_id != event_id) continue;
        if (event_id == EVT_AutomationPropertyChanged && !sub->prop_ids.empty()) {
            if (std::find(sub->prop_ids.begin(), sub->prop_ids.end(), prop_id) == sub->prop_ids.end())
                continue;
        }
        if (event_id == EVT_TextEdit_TextChanged && sub->textedit_change_type != 0 &&
            raised_te_type != sub->textedit_change_type) {
            continue;
        }
        if (event_id == EVT_Changes && !sub->change_types.empty()) {
            bool matched_chg = false;
            for (size_t i = 0; i < raised_change_n; ++i) {
                if (std::find(sub->change_types.begin(), sub->change_types.end(), raised_change_ptr[i]) != sub->change_types.end()) {
                    matched_chg = true;
                    break;
                }
            }
            if (!matched_chg) continue;
        }
        if (!sub->windows.empty()) {
            if (!prov_hwnd) continue;
            bool matched_win = false;
            for (HWND a : pre->prov_ancestors) {
                if (std::find(sub->windows.begin(), sub->windows.end(), a) != sub->windows.end()) {
                    matched_win = true;
                    break;
                }
            }
            if (!matched_win) continue;
        }
        if ((sub->root_hwnd || sub->root_prov_holder) &&
            !(sub->root_hwnd && sub->root_hwnd == desktop_hwnd && (sub->scope & (Scope_Children | Scope_Descendants)))) {
            /* Win10/11 parity (Wine uiautomation.c:17668): match only by RuntimeId or HWND, never raw pointer. */
            bool is_self = (!sub->root_rt_id.empty() && !pre->prov_rt_id.empty() && sub->root_rt_id == pre->prov_rt_id) ||
                           (sub->root_hwnd && prov_hwnd && sub->root_hwnd == prov_hwnd);
            bool is_child = (sub->root_hwnd && pre->prov_ancestors.size() >= 2 && pre->prov_ancestors[1] == sub->root_hwnd);
            bool is_desc = false;
            if (sub->root_hwnd) {
                for (size_t i = 1; i < pre->prov_ancestors.size(); ++i) {
                    if (pre->prov_ancestors[i] == sub->root_hwnd) { is_desc = true; break; }
                }
            }
            bool scope_ok = false;
            if ((sub->scope & Scope_Element) && is_self) scope_ok = true;
            if ((sub->scope & Scope_Children) && is_child) scope_ok = true;
            if ((sub->scope & Scope_Descendants) && is_desc) scope_ok = true;
            if (!scope_ok) continue;
        }
        if (!tt::try_vec_grow(targets, targets.size() + 1u)) break;
        sub->add_ref(); /* pure host atomic increment, zero guest code under lock */
        targets.push_back(sub);
    }
    pthread_mutex_unlock(&g_uia_lock);
    pre_undo.end();
    delete pre;

    if (targets.empty()) return;

    auto *ds = new (std::nothrow) DispatchCleanup();
    if (!ds) {
        for (UiaEventSub *sub : targets) sub->release();
        return;
    }
    ds->targets = std::move(targets);
    tt::UnwindUndo ds_undo(ds, uia_cleanup_dispatch);

    if (provider) {
        if (prov_hwnd && is_valid_hwnd(prov_hwnd)) {
            IRawElementProviderSimple_ *hw_p = invoke_provider_callback(prov_hwnd, 0 /* ProviderType_BaseHwnd */);
            tt::UnwindUndo hw_undo(hw_p, uia_unwind_release);
            IRawElementProviderSimple_ *nc_p = invoke_provider_callback(prov_hwnd, 2 /* ProviderType_NonClientArea */);
            tt::UnwindUndo nc_undo(nc_p, uia_unwind_release);
            UiaNode *sn = UiaNode::create(provider, prov_hwnd, nc_p, hw_p, false);
            ds->sender_node = static_cast<void *>(sn);
            nc_undo.end();
            tt::com_release_safe(nc_p);
            hw_undo.end();
            tt::com_release_safe(hw_p);
        } else {
            tt_UiaNodeFromProvider(provider, &ds->sender_node);
        }
    }

    void *sender_node = ds->sender_node;
    for (size_t i = 0; i < ds->targets.size(); ++i) {
        UiaEventSub *sub = ds->targets[i];
        ds->next = i;
        if (sub->c_callback && tt_code_callable((const void *)sub->c_callback)) {
            SAFEARRAY *req_sa = nullptr;
            BSTR ts = nullptr;
            if (sender_node) build_single_node_cache(sender_node, sub->cache_props, &req_sa, &ts);
            else ts = bstr_lit(u"");
            ds->cur_sa = req_sa;
            ds->cur_bstr = ts;
            { tt::AppCall app; sub->c_callback(args, req_sa, ts); }
            ds->cur_sa = nullptr;
            ds->cur_bstr = nullptr;
            if (req_sa) sa_destroy(req_sa);
            if (ts) tt_SysFreeString(ts);
        }
        if (sub->com_ev_handler) {
            IUIAutomationElement_ *el = sender_node ? make_com_element_from_node(sender_node, sub->is_v8_sub) : nullptr;
            ds->cur_el = el;
            { tt::AppCall app; sub->com_ev_handler->HandleAutomationEvent(el, event_id); }
            ds->cur_el = nullptr;
            if (el) el->Release();
        }
        if (sub->com_prop_handler) {
            IUIAutomationElement_ *el = sender_node ? make_com_element_from_node(sender_node, sub->is_v8_sub) : nullptr;
            ds->cur_el = el;
            tt_VariantInit(&ds->cur_var);
            if (new_prop_val) tt_VariantCopy(&ds->cur_var, new_prop_val);
            ds->has_var = true;
            { tt::AppCall app; sub->com_prop_handler->HandlePropertyChangedEvent(el, prop_id, ds->cur_var); }
            ds->has_var = false;
            tt_VariantClear(&ds->cur_var);
            ds->cur_el = nullptr;
            if (el) el->Release();
        }
        if (sub->com_struct_handler) {
            IUIAutomationElement_ *el = sender_node ? make_com_element_from_node(sender_node, sub->is_v8_sub) : nullptr;
            SAFEARRAY *sa = (rt_ids && rt_len > 0) ? make_int_safearray(rt_ids, (size_t)rt_len) : nullptr;
            ds->cur_el = el;
            ds->cur_sa = sa;
            { tt::AppCall app; sub->com_struct_handler->HandleStructureChangedEvent(el, struct_change_type, sa); }
            ds->cur_sa = nullptr;
            ds->cur_el = nullptr;
            if (sa) sa_destroy(sa);
            if (el) el->Release();
        }
        if (sub->com_focus_handler) {
            IUIAutomationElement_ *el = sender_node ? make_com_element_from_node(sender_node, sub->is_v8_sub) : nullptr;
            ds->cur_el = el;
            { tt::AppCall app; sub->com_focus_handler->HandleFocusChangedEvent(el); }
            ds->cur_el = nullptr;
            if (el) el->Release();
        }
        if (sub->com_textedit_handler && args_type == EvArgs_TextEditTextChanged) {
            IUIAutomationElement_ *el = sender_node ? make_com_element_from_node(sender_node, sub->is_v8_sub) : nullptr;
            ds->cur_el = el;
            { tt::AppCall app; sub->com_textedit_handler->HandleTextEditTextChangedEvent(el, raised_te_type, te_text_change); }
            ds->cur_el = nullptr;
            if (el) el->Release();
        }
        if (sub->com_changes_handler && args_type == EvArgs_Changes) {
            IUIAutomationElement_ *el = sender_node ? make_com_element_from_node(sender_node, sub->is_v8_sub) : nullptr;
            ds->cur_el = el;
            { tt::AppCall app; sub->com_changes_handler->HandleChangesEvent(el, chg_ptr, chg_count); }
            ds->cur_el = nullptr;
            if (el) el->Release();
        }
        if (sub->com_notif_handler && args_type == EvArgs_Notification) {
            IUIAutomationElement_ *el = sender_node ? make_com_element_from_node(sender_node, sub->is_v8_sub) : nullptr;
            ds->cur_el = el;
            { tt::AppCall app; sub->com_notif_handler->HandleNotificationEvent(el, notif_kind, notif_proc,
                                                                               notif_disp, notif_act); }
            ds->cur_el = nullptr;
            if (el) el->Release();
        }
        if (sub->com_activetext_handler) {
            IUIAutomationElement_ *el = sender_node ? make_com_element_from_node(sender_node, sub->is_v8_sub) : nullptr;
            IUIAutomationTextRange_ *tr = active_tr ? tt_uia::make_com_text_range(active_tr, sub->is_v8_sub) : nullptr;
            ds->cur_el = el;
            ds->cur_tr = tr;
            { tt::AppCall app; sub->com_activetext_handler->HandleActiveTextPositionChangedEvent(el, tr); }
            ds->cur_tr = nullptr;
            ds->cur_el = nullptr;
            if (tr) tr->Release();
            if (el) el->Release();
        }
        ds->next = i + 1;
        sub->release();
    }

    ds_undo.end();
    if (ds->sender_node) tt_UiaNodeRelease(ds->sender_node);
    delete ds;
}

/* ---- IRawElementProviderAdviseEvents + WinEvent hook for COM event handlers ---- */

pthread_mutex_t g_uia_hook_unhook_lock = PTHREAD_MUTEX_INITIALIZER;
HANDLE g_uia_winevent_hook = nullptr;
DWORD g_uia_winevent_tid = 0;
bool g_uia_winevent_ever_used = false;
int g_uia_com_event_count = 0;

void advise_provider_event_added(IRawElementProviderSimple_ *prov, int event_id, const std::vector<int> &props)
{
    if (!tt_probe_com_slots(prov, {0})) return;
    IRawElementProviderAdviseEvents_ *ae = nullptr;
    HRESULT qhr = uia_qi_local(prov, IID_IRawElementProviderAdviseEvents_, &ae);
    if (qhr == S_OK && ae) {
        tt::UnwindUndo ae_undo(ae, uia_unwind_release);
        if (tt_probe_com_slots(ae, {3})) {
            SAFEARRAY *sa = props.empty() ? nullptr : make_int_safearray(props.data(), props.size());
            tt::UnwindUndo sa_undo(sa, [](void *p) { sa_destroy(static_cast<SAFEARRAY *>(p)); });
            { tt::AppCall app; ae->AdviseEventAdded(event_id, sa); }
            sa_undo.end();
            if (sa) sa_destroy(sa);
        }
        ae_undo.end();
        tt::com_release_safe(ae);
    }
}

void advise_hwnd_providers_added(HWND hwnd, int event_id, const std::vector<int> &props)
{
    if (!hwnd || !is_valid_hwnd(hwnd)) return;
    IRawElementProviderSimple_ *main_p = query_hwnd_server_provider(hwnd);
    if (!main_p) main_p = invoke_provider_callback(hwnd, 1 /* ProviderType_Proxy */);
    tt::UnwindUndo main_undo(main_p, uia_unwind_release);
    IRawElementProviderSimple_ *hwnd_p = invoke_provider_callback(hwnd, 0 /* ProviderType_BaseHwnd */);
    tt::UnwindUndo hwnd_undo(hwnd_p, uia_unwind_release);
    IRawElementProviderSimple_ *nc_p = invoke_provider_callback(hwnd, 2 /* ProviderType_NonClientArea */);
    tt::UnwindUndo nc_undo(nc_p, uia_unwind_release);
    advise_provider_event_added(main_p, event_id, props);
    advise_provider_event_added(hwnd_p, event_id, props);
    advise_provider_event_added(nc_p, event_id, props);
    nc_undo.end(); tt::com_release_safe(nc_p);
    hwnd_undo.end(); tt::com_release_safe(hwnd_p);
    main_undo.end(); tt::com_release_safe(main_p);
}

bool hwnd_in_com_sub_scope(HWND hwnd, const UiaEventSub *sub, HWND desk)
{
    if (!sub->root_hwnd) return false;
    if (sub->root_hwnd == desk && (sub->scope & (Scope_Children | Scope_Descendants))) return true;
    if (sub->root_hwnd == hwnd && (sub->scope & Scope_Element)) return true;
    if (!(sub->scope & (Scope_Children | Scope_Descendants))) return false;
    bool is_anc = false;
    {
        HWND seen_sbo[64];
        size_t seen_n = 0;
        std::vector<HWND> seen_ov;
        auto visit = [&](HWND x) -> bool {
            for (size_t i = 0; i < seen_n; i++) if (seen_sbo[i] == x) return false;
            for (HWND s : seen_ov) if (s == x) return false;
            if (seen_n < 64) { seen_sbo[seen_n++] = x; return true; }
            if (!tt::try_vec_grow(seen_ov, seen_ov.size() + 1u)) return false;
            seen_ov.push_back(x);
            return true;
        };
        HWND walk = get_parent_hwnd(hwnd);
        bool first = true;
        while (walk && visit(walk)) {
            if (walk == sub->root_hwnd) {
                is_anc = first ? ((sub->scope & (Scope_Children | Scope_Descendants)) != 0)
                               : ((sub->scope & Scope_Descendants) != 0);
                break;
            }
            first = false;
            walk = get_parent_hwnd(walk);
        }
    }
    if (!is_anc) return false;
    /* Verify BaseHwnd fragment parent navigation isn't broken (Wine uiautomation.c:15471) */
    IRawElementProviderSimple_ *base = invoke_provider_callback(hwnd, 0 /* ProviderType_BaseHwnd */);
    if (base) {
        tt::UnwindUndo base_undo(base, uia_unwind_release);
        if (tt_probe_com_slots(base, {0})) {
            IRawElementProviderFragment_ *frag = nullptr;
            HRESULT qhr = uia_qi_local(base, IID_IRawElementProviderFragment_, &frag);
            if (qhr == S_OK && frag) {
                tt::UnwindUndo frag_undo(frag, uia_unwind_release);
                if (tt_probe_com_slots(frag, {3})) {
                    IRawElementProviderFragment_ *parent_frag = nullptr;
                    HRESULT hr = E_FAIL;
                    { tt::AppCall app; hr = frag->Navigate(Nav_Parent, &parent_frag); }
                    if (parent_frag) tt::com_release_safe(parent_frag);
                    else if (hr == S_OK) is_anc = false;
                }
                frag_undo.end();
                tt::com_release_safe(frag);
            }
        }
        base_undo.end();
        tt::com_release_safe(base);
    }
    return is_anc;
}

static void uia_release_subs(void *p)
{
    auto *v = static_cast<std::vector<UiaEventSub *> *>(p);
    if (!v) return;
    for (UiaEventSub *s : *v) s->release();
    delete v;
}

static WINAPI void uia_win_event_proc(HANDLE, DWORD ev, HWND hwnd, LONG obj, LONG child, DWORD, DWORD)
{
    static tt::FiberVal<bool> in_hook;
    tt_undo_left();
    if (in_hook.get() || !hwnd) return;
    if (ev == 0x8001u /* EVENT_OBJECT_DESTROY */ && obj == 0 /* OBJID_WINDOW */ && child == 0) {
        pthread_mutex_lock(&g_uia_lock);
        for (const auto &kv : g_events)
            if (kv.second) kv.second->advised_focus_hwnds.erase(hwnd);
        pthread_mutex_unlock(&g_uia_lock);
        return;
    }
    if (!is_valid_hwnd(hwnd)) return;

    std::vector<UiaEventSub *> *subs = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    for (const auto &kv : g_events) {
        UiaEventSub *s = kv.second;
        if (!s || !s->has_com_handler()) continue;
        if (!subs) {
            subs = new (std::nothrow) std::vector<UiaEventSub *>();
            if (!subs) break;
        }
        s->add_ref();
        subs->push_back(s);
    }
    pthread_mutex_unlock(&g_uia_lock);
    if (!subs) return;

    tt::UnwindUndo hook_undo(nullptr, [](void *p) { if (p) in_hook.set(false); });
    if (in_hook.set(true)) hook_undo.held((void *)1);
    {
        tt::UnwindUndo subs_undo(subs, uia_release_subs);

        HWND desk = get_desktop_hwnd();
        if (ev == 0x8002u /* EVENT_OBJECT_SHOW */ && obj == 0 /* OBJID_WINDOW */ && child == 0) {
            if (hwnd == desk || is_window_visible(hwnd)) {
                for (UiaEventSub *s : *subs) {
                    if (s->com_focus_handler) {
                        if (hwnd == desk) advise_hwnd_providers_added(hwnd, s->event_id, s->prop_ids);
                    } else if (hwnd_in_com_sub_scope(hwnd, s, desk)) {
                        advise_hwnd_providers_added(hwnd, s->event_id, s->prop_ids);
                    }
                }
            }
        } else if (ev == 0x8005u /* EVENT_OBJECT_FOCUS */ && obj == -4 /* OBJID_CLIENT */) {
            bool has_focus = false;
            bool any_first = false;
            for (UiaEventSub *s : *subs) {
                if (!s->com_focus_handler) continue;
                has_focus = true;
                pthread_mutex_lock(&g_uia_lock);
                if (s->advised_focus_hwnds.find(hwnd) == s->advised_focus_hwnds.end() &&
                    tt::try_hash_insert_probe(s->advised_focus_hwnds)) {
                    s->advised_focus_hwnds.insert(hwnd);
                    any_first = true;
                }
                pthread_mutex_unlock(&g_uia_lock);
            }
            if (has_focus) {
                IRawElementProviderSimple_ *srv = query_hwnd_server_provider(hwnd);
                if (srv) {
                    tt::UnwindUndo srv_undo(srv, uia_unwind_release);
                    if (any_first) {
                        advise_provider_event_added(srv, EVT_AutomationFocusChanged, {});
                        if (tt_probe_com_slots(srv, {0})) {
                            IRawElementProviderFragmentRoot_ *froot = nullptr;
                            HRESULT qhr = uia_qi_local(srv, IID_IRawElementProviderFragmentRoot_, &froot);
                            if (qhr == S_OK && froot) {
                                tt::UnwindUndo froot_undo(froot, uia_unwind_release);
                                if (tt_probe_com_slots(froot, {4})) {
                                    IRawElementProviderFragment_ *ffrag = nullptr;
                                    HRESULT ghr = E_FAIL;
                                    { tt::AppCall app; ghr = froot->GetFocus(&ffrag); }
                                    if (ghr == S_OK && ffrag) {
                                        tt::UnwindUndo ffrag_undo(ffrag, uia_unwind_release);
                                        if (tt_probe_com_slots(ffrag, {0})) {
                                            IRawElementProviderSimple_ *fsimple = nullptr;
                                            HRESULT sqhr = uia_qi_local(ffrag, IID_IRawElementProviderSimple_, &fsimple);
                                            if (sqhr == S_OK && fsimple) {
                                                tt::UnwindUndo fsimple_undo(fsimple, uia_unwind_release);
                                                if (fsimple != srv) {
                                                    UiaEventArgs_ fargs = { EvArgs_Simple, EVT_AutomationFocusChanged };
                                                    dispatch_uia_event(fsimple, EVT_AutomationFocusChanged, 0, &fargs, nullptr, 0, nullptr, 0);
                                                }
                                                fsimple_undo.end();
                                                tt::com_release_safe(fsimple);
                                            }
                                        }
                                        ffrag_undo.end();
                                        tt::com_release_safe(ffrag);
                                    }
                                }
                                froot_undo.end();
                                tt::com_release_safe(froot);
                            }
                        }
                    }
                    VARIANT kv = {};
                    tt_VariantInit(&kv);
                    HRESULT khr = E_FAIL;
                    if (tt_probe_com_slots(srv, {5})) { tt::AppCall app; khr = srv->GetPropertyValue(PROP_HasKeyboardFocus, &kv); }
                    bool has_kf = !(khr == S_OK && kv.vt == VT_BOOL && kv.boolVal == 0);
                    tt_VariantClear(&kv);
                    if (has_kf) {
                        UiaEventArgs_ fargs = { EvArgs_Simple, EVT_AutomationFocusChanged };
                        dispatch_uia_event(srv, EVT_AutomationFocusChanged, 0, &fargs, nullptr, 0, nullptr, 0);
                    }
                    srv_undo.end();
                    tt::com_release_safe(srv);
                } else {
                    typedef HRESULT (WINAPI *aofw_t)(HWND, DWORD, const GUID *, void **);
                    static void *s_aofw_;
                    auto pAofw = (aofw_t)tt_cached_builtin(&s_aofw_, "oleacc", "AccessibleObjectFromWindow");
                    IAccessible_uia_ *acc = nullptr;
                    if (pAofw && pAofw(hwnd, (DWORD)-4 /* OBJID_CLIENT */, &IID_IAccessible_, (void **)&acc) == S_OK && acc) {
                        tt::UnwindUndo acc_undo(acc, uia_unwind_release);
                        IRawElementProviderSimple_ *msaa = nullptr;
                        if (tt_UiaProviderFromIAccessible(acc, 0, 0, &msaa) == S_OK && msaa) {
                            tt::UnwindUndo msaa_undo(msaa, uia_unwind_release);
                            UiaEventArgs_ fargs = { EvArgs_Simple, EVT_AutomationFocusChanged };
                            dispatch_uia_event(msaa, EVT_AutomationFocusChanged, 0, &fargs, nullptr, 0, nullptr, 0);
                            msaa_undo.end();
                            tt::com_release_safe(msaa);
                        }
                        acc_undo.end();
                        tt::com_release_safe(acc);
                    }
                }
            }
        }

        subs_undo.end();
        uia_release_subs(subs);
    }
    hook_undo.back();
    in_hook.set(false);
}

void uia_com_event_hook_inc()
{
    bool need_install = false;
    pthread_mutex_lock(&g_uia_lock);
    ++g_uia_com_event_count;
    if (!g_uia_winevent_hook) need_install = true;
    pthread_mutex_unlock(&g_uia_lock);
    if (!need_install) return;

    typedef HANDLE (WINAPI *set_t)(DWORD, DWORD, HMODULE, void *, DWORD, DWORD, DWORD);
    typedef BOOL (WINAPI *unhook_t)(HANDLE);
    static void *s_set_, *s_unhook_;
    auto pSet = (set_t)tt_cached_builtin(&s_set_, "user32", "SetWinEventHook");
    if (!pSet) return;
    HANDLE hh = pSet(0x8001u /* EVENT_OBJECT_DESTROY */, 0x8005u /* EVENT_OBJECT_FOCUS */,
                     nullptr, (void *)uia_win_event_proc, 0, 0, 0 /* WINEVENT_OUTOFCONTEXT */);
    if (!hh) return;
    DWORD tid = (DWORD)tt_ensure_thread()->tid;
    bool discard = false;
    pthread_mutex_lock(&g_uia_lock);
    if (g_uia_com_event_count > 0 && !g_uia_winevent_hook) {
        g_uia_winevent_hook = hh;
        g_uia_winevent_tid = tid;
        __atomic_store_n(&g_uia_winevent_ever_used, true, __ATOMIC_RELEASE);
    } else {
        discard = true;
    }
    pthread_mutex_unlock(&g_uia_lock);
    if (discard) {
        auto pUnhook = (unhook_t)tt_cached_builtin(&s_unhook_, "user32", "UnhookWinEvent");
        if (pUnhook) pUnhook(hh);
    }
}

void uia_com_event_hook_dec(int count)
{
    if (count <= 0) return;
    HANDLE old = nullptr;
    pthread_mutex_lock(&g_uia_hook_unhook_lock);
    pthread_mutex_lock(&g_uia_lock);
    g_uia_com_event_count -= count;
    if (g_uia_com_event_count <= 0) {
        g_uia_com_event_count = 0;
        old = g_uia_winevent_hook;
        g_uia_winevent_hook = nullptr;
        g_uia_winevent_tid = 0;
    }
    pthread_mutex_unlock(&g_uia_lock);
    if (old) {
        typedef BOOL (WINAPI *unhook_t)(HANDLE);
        static void *s_unhook_;
        auto pUnhook = (unhook_t)tt_cached_builtin(&s_unhook_, "user32", "UnhookWinEvent");
        if (pUnhook) pUnhook(old);
    }
    pthread_mutex_unlock(&g_uia_hook_unhook_lock);
}

/* ---- COM Client Implementation (CUIAutomation / CUIAutomation8) ---- */

/* Evaluate a COM IUIAutomationCondition_ directly on a HUIANODE */
bool eval_com_condition(void *hnode, IUIAutomationCondition_ *cond, int depth);

class ComBoolCondition final : public tt::Com<ComBoolCondition, IUIAutomationBoolCondition_> {
    BOOL val_;
public:
    explicit ComBoolCondition(BOOL v) : val_(v ? TRUE : FALSE) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        return qi(iid, out, { &IID_IUIAutomationCondition_, &IID_IUIAutomationBoolCondition_ });
    }
    HRESULT WINAPI get_BooleanValue(BOOL *boolVal) override
    {
        if (!boolVal || !tt_mem_writable(boolVal, sizeof *boolVal)) return E_POINTER;
        *boolVal = val_;
        return S_OK;
    }
};

class ComPropCondition final : public tt::Com<ComPropCondition, IUIAutomationPropertyCondition_> {
    LONG own_refs_ = 1;
    int prop_id_;
    VARIANT val_ = {};
    int flags_;
public:
    ComPropCondition(int pid, const VARIANT &v, int fl) : prop_id_(pid), flags_(fl)
    {
        tt_VariantInit(&val_);
        tt_VariantCopy(&val_, &v);
    }
    ~ComPropCondition() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ComPropCondition *>(p);
        if (!self || tt_unwind_ending) return;
        VARIANT v = self->val_;
        tt_VariantInit(&self->val_);
        delete self;
        tt_VariantClear(&v);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        return qi(iid, out, { &IID_IUIAutomationCondition_, &IID_IUIAutomationPropertyCondition_ });
    }
    HRESULT WINAPI get_PropertyId(int *p) override
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return E_POINTER;
        *p = prop_id_;
        return S_OK;
    }
    HRESULT WINAPI get_PropertyValue(VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER;
        tt_VariantInit(v);
        return tt_VariantCopy(v, &val_);
    }
    HRESULT WINAPI get_PropertyConditionFlags(int *f) override
    {
        if (!f || !tt_mem_writable(f, sizeof *f)) return E_POINTER;
        *f = flags_;
        return S_OK;
    }
};

struct AdoptTag {};

template <class Iface, const GUID *IID_This>
class ComMultiCondition final : public tt::Com<ComMultiCondition<Iface, IID_This>, Iface> {
    tt::TryBuf children_;
    size_t owned_n_ = 0;
    size_t child_count() const { return children_.size() / sizeof(IUIAutomationCondition_ *); }
    IUIAutomationCondition_ *child_at(size_t i) const
    {
        return reinterpret_cast<IUIAutomationCondition_ *const *>(children_.data())[i];
    }
public:
    explicit ComMultiCondition(tt::TryBuf c) : children_(std::move(c)), owned_n_(0)
    {
        tt::UnwindUndo self_u(this, destroy);
        size_t n = child_count();
        auto *arr = const_cast<IUIAutomationCondition_ **>(
            reinterpret_cast<IUIAutomationCondition_ *const *>(children_.data()));
        for (size_t i = 0; i < n; ++i) {
            if (arr[i] && !tt::com_addref_safe(arr[i])) arr[i] = nullptr;
            owned_n_ = i + 1;
        }
        self_u.end();
    }
    explicit ComMultiCondition(AdoptTag) {}
    void adopt_children(tt::TryBuf c) { children_ = std::move(c); owned_n_ = child_count(); }
    LONG own_refs_ = 1;
    ~ComMultiCondition() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ComMultiCondition *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->owned_n_) {
            tt::UnwindUndo retry(self, destroy);
            while (self->owned_n_) {
                size_t idx = --self->owned_n_;
                IUIAutomationCondition_ *c = self->child_at(idx);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (c) tt::com_release_safe(c);
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        return this->qi(iid, out, { &IID_IUIAutomationCondition_, IID_This });
    }
    HRESULT WINAPI get_ChildCount(int *cnt) override
    {
        if (!cnt || !tt_mem_writable(cnt, sizeof *cnt)) return E_POINTER;
        *cnt = (int)child_count();
        return S_OK;
    }
    HRESULT WINAPI GetChildrenAsNativeArray(IUIAutomationCondition_ ***arr, int *cnt) override
    {
        if (!arr || !cnt || !tt_mem_writable(arr, sizeof *arr) || !tt_mem_writable(cnt, sizeof *cnt)) {
            if (arr && tt_mem_writable(arr, sizeof *arr)) *arr = nullptr;
            return E_POINTER;
        }
        *arr = nullptr;
        *cnt = 0;
        size_t n = child_count();
        if (n == 0) return S_OK;
        UiaSelfPin<ComMultiCondition> self_pin(this);
        size_t nb = n * sizeof(IUIAutomationCondition_ *);
        struct NativeArrState {
            IUIAutomationCondition_ **buf = nullptr;
            tt::TryBuf staged;
            size_t done = 0;
            size_t rel_from = 0;
            void drain()
            {
                if (auto *b = buf) {
                    buf = nullptr;
                    tt_CoTaskMemFree(b);
                }
                auto *ptrs = reinterpret_cast<IUIAutomationCondition_ *const *>(staged.data());
                while (rel_from < done) {
                    auto *c = ptrs[rel_from++];
                    tt::com_release_safe(c);
                }
            }
            static void cleanup(void *p)
            {
                auto *s = static_cast<NativeArrState *>(p);
                if (!s) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(s, cleanup);
                    s->drain();
                    rearm.end();
                }
                delete s;
            }
        };
        auto *st = new (std::nothrow) NativeArrState();
        if (!st || !st->staged.reserve(nb)) { delete st; return E_OUTOFMEMORY; }
        auto *buf = (IUIAutomationCondition_ **)tt_CoTaskMemAlloc(nb);
        if (!buf) { delete st; return E_OUTOFMEMORY; }
        st->buf = buf;
        tt::UnwindUndo arr_undo(st, NativeArrState::cleanup);
        for (size_t i = 0; i < n; ++i) {
            IUIAutomationCondition_ *ch = child_at(i);
            IUIAutomationCondition_ *out_ch = (ch && tt::com_addref_safe(ch)) ? ch : nullptr;
            st->staged.append(&out_ch, sizeof out_ch);
            st->done = i + 1;
        }
        memcpy(buf, st->staged.data(), nb);
        int nc = (int)n;
        bool ok = tt_mem_writable(cnt, sizeof *cnt) && tt_mem_writable(arr, sizeof *arr) &&
                  uia_poke(cnt, nc);
        if (ok && !uia_poke(arr, buf)) {
            int zc = 0;
            uia_poke(cnt, zc);
            ok = false;
        }
        if (!ok) {
            st->drain();
            arr_undo.end();
            delete st;
            return E_POINTER;
        }
        arr_undo.end();
        delete st;
        return S_OK;
    }
    HRESULT WINAPI GetChildren(SAFEARRAY **sa_out) override
    {
        if (!sa_out || !tt_mem_writable(sa_out, sizeof *sa_out)) return E_POINTER;
        *sa_out = nullptr;
        UiaSelfPin<ComMultiCondition> self_pin(this);
        size_t n = child_count();
        SAFEARRAY *sa = sa_create_vec(VT_UNKNOWN, 0, (ULONG)n);
        if (!sa) return E_OUTOFMEMORY;
        tt::UnwindUndo sa_undo(sa, [](void *p) { sa_destroy(static_cast<SAFEARRAY *>(p)); });
        for (size_t i = 0; i < n; ++i) {
            LONG idx = (LONG)i;
            sa_put_elem(sa, &idx, child_at(i));
        }
        sa_undo.end();
        if (!uia_poke(sa_out, sa)) {
            sa_destroy(sa);
            return E_POINTER;
        }
        return S_OK;
    }
};
using ComAndCondition = ComMultiCondition<IUIAutomationAndCondition_, &IID_IUIAutomationAndCondition_>;
using ComOrCondition  = ComMultiCondition<IUIAutomationOrCondition_,  &IID_IUIAutomationOrCondition_>;

class ComNotCondition final : public tt::Com<ComNotCondition, IUIAutomationNotCondition_> {
    LONG own_refs_ = 1;
    IUIAutomationCondition_ *child_;
public:
    explicit ComNotCondition(IUIAutomationCondition_ *c) : child_(nullptr)
    {
        if (c) {
            tt::UnwindUndo self_u(this, destroy);
            if (tt::com_addref_safe(c)) child_ = c;
            self_u.end();
        }
    }
    ~ComNotCondition() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ComNotCondition *>(p);
        if (!self || tt_unwind_ending) return;
        IUIAutomationCondition_ *ch = self->child_;
        self->child_ = nullptr;
        delete self;
        if (ch) tt::com_release_safe(ch);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        return qi(iid, out, { &IID_IUIAutomationCondition_, &IID_IUIAutomationNotCondition_ });
    }
    HRESULT WINAPI GetChild(IUIAutomationCondition_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_POINTER;
        *c = nullptr;
        UiaSelfPin<ComNotCondition> self_pin(this);
        IUIAutomationCondition_ *ch = child_;
        if (ch && tt::com_addref_safe(ch)) {
            if (!uia_poke(c, ch)) {
                tt::com_release_safe(ch);
                return E_POINTER;
            }
        }
        return S_OK;
    }
};

static void uia_cleanup_cond_vec(void *p)
{
    auto *v = static_cast<std::vector<IUIAutomationCondition_ *> *>(p);
    if (!v) return;
    tt::UnwindUndo retry(v, uia_cleanup_cond_vec);
    while (!v->empty()) {
        auto *c = v->back();
        v->pop_back();
        tt::com_release_safe(c);
    }
    retry.end();
    delete v;
}

struct UiaEvalPropVars {
    VARIANT expected = {}, actual = {};
    bool has_expected = false, has_actual = false;
    static void cleanup(void *p)
    {
        auto *v = static_cast<UiaEvalPropVars *>(p);
        if (!v) return;
        tt::UnwindUndo retry(v, cleanup);
        if (v->has_actual) { v->has_actual = false; tt_VariantClear(&v->actual); }
        if (v->has_expected) { v->has_expected = false; tt_VariantClear(&v->expected); }
        retry.end();
        delete v;
    }
};

static void uia_unwind_cotask_free(void *p) { if (p) tt_CoTaskMemFree(p); }

bool eval_com_condition(void *hnode, IUIAutomationCondition_ *cond, int depth)
{
    if (!cond) return true;
    if (tt_stack_ends(65536) || !tt_probe_com_slots(cond, {0})) return false;
    IUIAutomationBoolCondition_ *bc = nullptr;
    HRESULT qhr = uia_qi_local(cond, IID_IUIAutomationBoolCondition_, &bc);
    if (qhr == S_OK && bc) {
        tt::UnwindUndo bc_u(bc, uia_unwind_release);
        BOOL bv = FALSE;
        if (tt_probe_com_slots(bc, {3})) { tt::AppCall app; bc->get_BooleanValue(&bv); }
        bc_u.end();
        tt::com_release_safe(bc);
        return bv != FALSE;
    }
    IUIAutomationPropertyCondition_ *pc = nullptr;
    qhr = uia_qi_local(cond, IID_IUIAutomationPropertyCondition_, &pc);
    if (qhr == S_OK && pc) {
        tt::UnwindUndo pc_u(pc, uia_unwind_release);
        auto *pv = new (std::nothrow) UiaEvalPropVars();
        if (!pv) { pc_u.end(); tt::com_release_safe(pc); return false; }
        tt::UnwindUndo pv_u(pv, UiaEvalPropVars::cleanup);
        int pid = 0, fl = 0;
        bool got = false;
        if (tt_probe_com_slots(pc, {3, 4, 5})) {
            VARIANT tmp = {};
            HRESULT h1, h2 = E_FAIL, h3 = E_FAIL;
            { tt::AppCall app; h1 = pc->get_PropertyId(&pid); }
            if (h1 == S_OK) {
                { tt::AppCall app; h2 = pc->get_PropertyValue(&tmp); }
                pv->expected = tmp;
                pv->has_expected = true;
                if (h2 == S_OK) {
                    { tt::AppCall app; h3 = pc->get_PropertyConditionFlags(&fl); }
                    got = (h3 == S_OK);
                }
            }
        }
        pc_u.end();
        tt::com_release_safe(pc);
        bool ok = false;
        if (got) {
            VARIANT act = {};
            HRESULT ghr = tt_UiaGetPropertyValue(hnode, pid, &act);
            pv->actual = act;
            pv->has_actual = true;
            if (ghr == S_OK) ok = variant_matches_condition(pv->actual, pv->expected, fl);
        }
        pv_u.end();
        UiaEvalPropVars::cleanup(pv);
        return ok;
    }
    IUIAutomationNotCondition_ *nc = nullptr;
    qhr = uia_qi_local(cond, IID_IUIAutomationNotCondition_, &nc);
    if (qhr == S_OK && nc) {
        tt::UnwindUndo nc_u(nc, uia_unwind_release);
        IUIAutomationCondition_ *ch = nullptr;
        HRESULT ghr = E_FAIL;
        if (tt_probe_com_slots(nc, {3})) { tt::AppCall app; ghr = nc->GetChild(&ch); }
        tt::UnwindUndo ch_u(ch, uia_unwind_release);
        nc_u.end();
        tt::com_release_safe(nc);
        if (ghr != S_OK) { ch_u.end(); tt::com_release_safe(ch); return false; }
        bool r = !eval_com_condition(hnode, ch, depth + 1);
        ch_u.end();
        tt::com_release_safe(ch);
        return r;
    }
    auto eval_multi = [&](auto *mc, bool is_and) -> bool {
        tt::UnwindUndo mc_u(mc, uia_unwind_release);
        IUIAutomationCondition_ **arr = nullptr;
        int cnt = 0;
        HRESULT hr = E_FAIL;
        if (tt_probe_com_slots(mc, {4})) { tt::AppCall app; hr = mc->GetChildrenAsNativeArray(&arr, &cnt); }
        tt::UnwindUndo arr_u(hr >= 0 ? (void *)arr : nullptr, uia_unwind_cotask_free);
        if (hr < 0) {
            arr_u.end();
            mc_u.end();
            tt::com_release_safe(mc);
            return false;
        }
        if (!arr || cnt <= 0 || !tt_probe_read_array(arr, (size_t)cnt, sizeof(arr[0]))) {
            arr_u.end();
            if (arr) tt_CoTaskMemFree(arr);
            mc_u.end();
            tt::com_release_safe(mc);
            return is_and;
        }
        size_t bytes = (size_t)cnt * sizeof(IUIAutomationCondition_ *);
        auto *v = new (std::nothrow) std::vector<IUIAutomationCondition_ *>();
        if (!v || !tt::try_vec_grow(*v, (size_t)cnt)) {
            delete v;
            for (int i = 0; i < cnt; ++i) {
                IUIAutomationCondition_ *c = nullptr;
                if (!tt_probe_peek_copy(&c, arr + i, sizeof c)) break;
                tt::com_release_safe(c);
            }
            arr_u.end();
            tt_CoTaskMemFree(arr);
            mc_u.end();
            tt::com_release_safe(mc);
            return false;
        }
        v->resize((size_t)cnt);
        if (!tt_probe_peek_copy(v->data(), arr, bytes)) {
            delete v;
            arr_u.end();
            tt_CoTaskMemFree(arr);
            mc_u.end();
            tt::com_release_safe(mc);
            return is_and;
        }
        /* Reverse so back-to-front drain evaluates children left-to-right while keeping UnwindUndo consistent. */
        std::reverse(v->begin(), v->end());
        tt::UnwindUndo v_u(v, uia_cleanup_cond_vec);
        arr_u.end();
        tt_CoTaskMemFree(arr);
        mc_u.end();
        tt::com_release_safe(mc);
        bool ok = is_and;
        bool need_eval = true;
        while (!v->empty()) {
            IUIAutomationCondition_ *sub = v->back();
            v->pop_back();
            tt::UnwindUndo sub_u(sub, uia_unwind_release);
            if (need_eval) {
                bool res = eval_com_condition(hnode, sub, depth + 1);
                if (is_and ? !res : res) { ok = res; need_eval = false; }
            }
            sub_u.end();
            tt::com_release_safe(sub);
        }
        v_u.end();
        delete v;
        return ok;
    };
    IUIAutomationAndCondition_ *ac = nullptr;
    qhr = uia_qi_local(cond, IID_IUIAutomationAndCondition_, &ac);
    if (qhr == S_OK && ac) return eval_multi(ac, true);
    IUIAutomationOrCondition_ *oc = nullptr;
    qhr = uia_qi_local(cond, IID_IUIAutomationOrCondition_, &oc);
    if (qhr == S_OK && oc) return eval_multi(oc, false);
    return false;
}

class ComCacheRequest final : public tt::Com<ComCacheRequest, IUIAutomationCacheRequest_> {
public:
    LONG own_refs_ = 1;
    mutable pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<int> props;
    std::vector<int> patterns;
    int scope = Scope_Element;
    int mode = 1; /* AutomationElementMode_Full */
    tt::ComBoxNode<IUIAutomationCondition_> *filter_ = nullptr;

    static void unref_filter_node(void *p)
    {
        if (p) static_cast<tt::ComBoxNode<IUIAutomationCondition_> *>(p)->release();
    }

    explicit ComCacheRequest(IUIAutomationCondition_ *f)
        : filter_(tt::ComBoxNode<IUIAutomationCondition_>::adopt(f)) {}
    ~ComCacheRequest()
    {
        pthread_mutex_destroy(&mu_);
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ComCacheRequest *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        if (auto *old = self->filter_) {
            self->filter_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            old->release();
        }
        retry.end();
        delete self;
    }

    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        return qi(iid, out, { &IID_IUIAutomationCacheRequest_ });
    }
    HRESULT WINAPI AddProperty(int pid) override
    {
        if (pid < 30000 || pid > 30200) return E_INVALIDARG;
        tt::ScopedLock g(mu_);
        if (!tt::try_vec_grow(props, props.size() + 1u)) return E_OUTOFMEMORY;
        props.push_back(pid);
        return S_OK;
    }
    HRESULT WINAPI AddPattern(int pid) override
    {
        tt::ScopedLock g(mu_);
        if (!tt::try_vec_grow(patterns, patterns.size() + 1u)) return E_OUTOFMEMORY;
        patterns.push_back(pid);
        return S_OK;
    }
    HRESULT WINAPI Clone(IUIAutomationCacheRequest_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        UiaSelfPin<ComCacheRequest> self_pin(this);
        tt::ComBoxNode<IUIAutomationCondition_> *fnode = nullptr;
        {
            tt::ScopedLock g(mu_);
            if (filter_) { filter_->pin(); fnode = filter_; }
        }
        IUIAutomationCondition_ *fclone = nullptr;
        if (fnode) {
            tt::UnwindUndo f_undo(fnode, unref_filter_node);
            if (tt::com_addref_safe(fnode->ptr)) fclone = fnode->ptr;
            f_undo.end();
            tt::UnwindUndo fc_undo(fclone, uia_unwind_release);
            fnode->release();
            fc_undo.end();
        }
        ComCacheRequest *c = new (std::nothrow) ComCacheRequest(fclone);
        if (!c) { tt::com_release_safe(fclone); return E_OUTOFMEMORY; }
        bool clone_ok = true;
        {
            tt::ScopedLock g(mu_);
            if (!tt::try_vec_grow(c->props, props.size()) || !tt::try_vec_grow(c->patterns, patterns.size())) {
                clone_ok = false;
            } else {
                c->props.assign(props.begin(), props.end());
                c->patterns.assign(patterns.begin(), patterns.end());
                c->scope = scope;
                c->mode = mode;
            }
        }
        if (!clone_ok) { c->Release(); return E_OUTOFMEMORY; }
        IUIAutomationCacheRequest_ *res = c;
        if (!uia_poke(out, res)) { c->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_TreeScope(int *s) override
    {
        if (!s || !tt_mem_writable(s, sizeof *s)) return E_POINTER;
        int v;
        { tt::ScopedLock g(mu_); v = scope; }
        *s = v;
        return S_OK;
    }
    HRESULT WINAPI put_TreeScope(int s) override
    {
        if (s == 0 || (s & ~7) != 0) return E_INVALIDARG;
        tt::ScopedLock g(mu_);
        scope = s;
        return S_OK;
    }
    HRESULT WINAPI get_TreeFilter(IUIAutomationCondition_ **f) override
    {
        if (!f || !tt_mem_writable(f, sizeof *f)) return E_POINTER;
        *f = nullptr;
        tt::ComBoxNode<IUIAutomationCondition_> *fnode = nullptr;
        {
            tt::ScopedLock g(mu_);
            if (filter_) { filter_->pin(); fnode = filter_; }
        }
        if (fnode) {
            tt::UnwindUndo f_undo(fnode, unref_filter_node);
            IUIAutomationCondition_ *fp = fnode->ptr;
            bool ok = tt::com_addref_safe(fp);
            f_undo.end();
            tt::UnwindUndo fp_undo(ok ? fp : nullptr, uia_unwind_release);
            fnode->release();
            fp_undo.end();
            if (ok && !uia_poke(f, fp)) { tt::com_release_safe(fp); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI put_TreeFilter(IUIAutomationCondition_ *f) override
    {
        if (!f) return E_POINTER;
        if (!tt_probe_com_slots(f, {0})) return E_INVALIDARG;
        UiaSelfPin<ComCacheRequest> self_pin(this);
        IUIAutomationCondition_ *ci = nullptr;
        HRESULT qhr = uia_qi_local(f, IID_IUIAutomationCondition_, &ci);
        if (qhr != S_OK || !ci) return E_FAIL;
        auto *next = tt::ComBoxNode<IUIAutomationCondition_>::adopt(ci);
        if (!next) return E_OUTOFMEMORY;
        tt::ComBoxNode<IUIAutomationCondition_> *old = nullptr;
        {
            tt::ScopedLock g(mu_);
            old = filter_;
            filter_ = next;
        }
        if (old) old->release();
        return S_OK;
    }
    HRESULT WINAPI get_AutomationElementMode(int *m) override
    {
        if (!m || !tt_mem_writable(m, sizeof *m)) return E_POINTER;
        int v;
        { tt::ScopedLock g(mu_); v = mode; }
        *m = v;
        return S_OK;
    }
    HRESULT WINAPI put_AutomationElementMode(int m) override
    {
        if (m < 0 || m > 1) return E_INVALIDARG;
        tt::ScopedLock g(mu_);
        mode = m;
        return S_OK;
    }
};

class ComElementArray final : public tt::Com<ComElementArray, IUIAutomationElementArray_> {
    LONG own_refs_ = 1;
    std::vector<IUIAutomationElement_ *> items_;
public:
    explicit ComElementArray(std::vector<IUIAutomationElement_ *> v) : items_(std::move(v)) {}
    ~ComElementArray() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ComElementArray *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->items_.empty()) {
                auto *e = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (e) tt::com_release_safe(e);
            }
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        return qi(iid, out, { &IID_IUIAutomationElementArray_ });
    }
    HRESULT WINAPI get_Length(int *len) override
    {
        if (!len || !tt_mem_writable(len, sizeof *len)) return E_POINTER;
        int n = (int)items_.size();
        return uia_poke(len, n) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI GetElement(int idx, IUIAutomationElement_ **el) override
    {
        if (!tt_probe_out_ptr(reinterpret_cast<void **>(el))) return E_POINTER;
        if (idx < 0 || (size_t)idx >= items_.size()) return E_INVALIDARG;
        IUIAutomationElement_ *item = items_[(size_t)idx];
        if (item) item->AddRef();
        if (!uia_poke(el, item)) {
            if (item) tt::com_release_safe(item);
            return E_POINTER;
        }
        return S_OK;
    }
};

static bool is_element_prop(int pid)
{
    return pid == PROP_LabeledBy || pid == 30068 /* GridItemContainingGrid */ ||
           pid == 30082 /* TableItemContainingGrid */ || pid == 30117 /* AnnotationTarget */;
}
static bool is_element_array_prop(int pid)
{
    switch (pid) {
    case 30059: /* SelectionSelection */
    case 30080: /* TableRowHeaders */
    case 30081: /* TableColumnHeaders */
    case 30083: /* TableItemRowHeaderItems */
    case 30084: /* TableItemColumnHeaderItems */
    case 30104: /* ControllerFor */
    case 30105: /* DescribedBy */
    case 30106: /* FlowsTo */
    case 30139: /* DragGrabbedItems */
    case 30148: /* FlowsFrom */
    case 30156: /* AnnotationObjects */
        return true;
    default:
        return false;
    }
}

static UiaNode *acquire_node_from_com_element(IUIAutomationElement_ *el);

class ComElement final : public tt::Com<ComElement, IUIAutomationElement9_> {
    void *hnode_ = nullptr;
    bool is_v8_ = false;

    HRESULT get_bstr_prop(int pid, BSTR *out)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        VARIANT v = {};
        HRESULT hr = tt_UiaGetPropertyValue(hnode_, pid, &v);
        if (hr < 0) return hr;
        if (v.vt == VT_BSTR && v.bstrVal) {
            BSTR b = v.bstrVal;
            if (!uia_poke(out, b)) { tt_VariantClear(&v); return E_POINTER; }
            return S_OK;
        }
        tt_VariantClear(&v);
        BSTR empty = bstr_lit(u"");
        if (!empty) return E_OUTOFMEMORY;
        if (!uia_poke(out, empty)) { tt_SysFreeString(empty); return E_POINTER; }
        return S_OK;
    }
    HRESULT get_int_prop(int pid, int *out, int defv = 0)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = defv;
        VARIANT v = {};
        HRESULT hr = tt_UiaGetPropertyValue(hnode_, pid, &v);
        if (hr < 0) return hr;
        bool ok = true;
        if (v.vt == VT_I4 || v.vt == VT_INT || v.vt == VT_UI4) {
            int val = (int)v.lVal;
            ok = uia_poke(out, val);
        }
        tt_VariantClear(&v);
        return ok ? S_OK : E_POINTER;
    }
    HRESULT get_bool_prop(int pid, BOOL *out, BOOL defv = FALSE)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = defv;
        VARIANT v = {};
        HRESULT hr = tt_UiaGetPropertyValue(hnode_, pid, &v);
        if (hr < 0) return hr;
        bool ok = true;
        if (v.vt == VT_BOOL) {
            BOOL val = (v.boolVal != 0) ? TRUE : FALSE;
            ok = uia_poke(out, val);
        }
        tt_VariantClear(&v);
        return ok ? S_OK : E_POINTER;
    }

    static void drop_elem_vec(std::vector<IUIAutomationElement_ *> *v)
    {
        for (size_t i = 0; i < v->size(); ++i) {
            IUIAutomationElement_ *e = (*v)[i];
            if (!e) continue;
            (*v)[i] = nullptr;
            e->Release();
        }
    }
    void collect_matches_rec(void *cur, int scope, IUIAutomationCondition_ *cond, bool first_only,
                             int depth, std::unordered_set<UiaNodeKey, UiaNodeKeyHash> &seen,
                             std::vector<IUIAutomationElement_ *> &out)
    {
        if (tt_stack_ends(65536) || (first_only && !out.empty())) return;
        if ((scope & Scope_Element) && depth == 0) {
            if (eval_com_condition(cur, cond, 0)) {
                out.push_back(make_com_element_from_node(cur, is_v8_));
                if (first_only) return;
            }
        }
        if ((scope & Scope_Children) || (scope & Scope_Descendants)) {
            void *ch = navigate_one_step(cur, Nav_FirstChild);
            tt::UnwindUndo ch_u(ch, uia_unwind_node);
            while (ch) {
                UiaNodeKey k = uia_node_key(ch);
                if ((k.prov || k.hwnd) && !seen.insert(k).second) { ch_u.end(); tt_UiaNodeRelease(ch); ch = nullptr; break; }
                if (eval_com_condition(ch, cond, 0)) {
                    out.push_back(make_com_element_from_node(ch, is_v8_));
                    if (first_only) { ch_u.end(); tt_UiaNodeRelease(ch); return; }
                }
                if (scope & Scope_Descendants) {
                    collect_matches_rec(ch, Scope_Descendants, cond, first_only, depth + 1, seen, out);
                    if (first_only && !out.empty()) { ch_u.end(); tt_UiaNodeRelease(ch); return; }
                }
                void *next = navigate_one_step(ch, Nav_NextSibling);
                void *old = ch;
                ch = next;
                ch_u.held(ch);
                tt_UiaNodeRelease(old);
            }
            if (ch) { ch_u.end(); tt_UiaNodeRelease(ch); }
            else ch_u.end();
        }
    }
    void collect_matches(void *cur, int scope, IUIAutomationCondition_ *cond, bool first_only,
                         int depth, std::vector<IUIAutomationElement_ *> &out)
    {
        tt::Box<std::unordered_set<UiaNodeKey, UiaNodeKeyHash>> seen;
        if (!seen) return;
        UiaNodeKey rk = uia_node_key(cur);
        if (rk.prov || rk.hwnd) seen->insert(rk);
        collect_matches_rec(cur, scope, cond, first_only, depth, *seen, out);
    }

    IUIAutomationElement_ *cached_parent_ = nullptr;
public:
    explicit ComElement(void *hnode, bool is_v8 = false) : is_v8_(is_v8)
    {
        hnode_ = static_cast<void *>(acquire_node(hnode));
        pthread_mutex_lock(&g_uia_lock);
        if (tt::try_hash_insert_probe(g_live_elements))
            g_live_elements.insert(static_cast<IUIAutomationElement_ *>(this));
        pthread_mutex_unlock(&g_uia_lock);
    }
    ~ComElement()
    {
        pthread_mutex_lock(&g_uia_lock);
        g_live_elements.erase(static_cast<IUIAutomationElement_ *>(this));
        pthread_mutex_unlock(&g_uia_lock);
        if (cached_parent_) cached_parent_->Release();
        if (hnode_) tt_UiaNodeRelease(hnode_);
    }
    void *hnode() const { return hnode_; }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = is_v8_
            ? qi(iid, out, { &IID_IUIAutomationElement_, &IID_IUIAutomationElement2_,
                             &IID_IUIAutomationElement3_, &IID_IUIAutomationElement4_,
                             &IID_IUIAutomationElement5_, &IID_IUIAutomationElement6_,
                             &IID_IUIAutomationElement7_, &IID_IUIAutomationElement8_,
                             &IID_IUIAutomationElement9_ })
            : qi(iid, out, { &IID_IUIAutomationElement_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI SetFocus() override
    {
        UiaNode *n = acquire_node(hnode_);
        if (!n) return UIA_E_ELEMENTNOTAVAILABLE_;
        IRawElementProviderSimple_ *p = nullptr;
        HWND h = nullptr;
        bool disc = false;
        snapshot_node_provider(n, &p, &h, &disc);
        n->Release();
        if (disc) { tt::com_release_safe(p); return UIA_E_ELEMENTNOTAVAILABLE_; }
        if (p) {
            tt::UnwindUndo p_undo(p, uia_unwind_release);
            if (tt_probe_com_slots(p, {0})) {
                IRawElementProviderFragment_ *f = nullptr;
                HRESULT qhr = uia_qi_local(p, IID_IRawElementProviderFragment_, &f);
                if (qhr == S_OK && f) {
                    tt::UnwindUndo f_undo(f, uia_unwind_release);
                    HRESULT hr = E_FAIL;
                    if (tt_probe_com_slots(f, {7})) { tt::AppCall app; hr = f->SetFocus(); }
                    f_undo.end();
                    tt::com_release_safe(f);
                    p_undo.end();
                    tt::com_release_safe(p);
                    return hr;
                }
            }
            p_undo.end();
            tt::com_release_safe(p);
        }
        return S_OK;
    }
    HRESULT WINAPI GetRuntimeId(SAFEARRAY **rt) override { return tt_UiaGetRuntimeId(hnode_, rt); }
    HRESULT WINAPI FindFirst(int scope, IUIAutomationCondition_ *cond, IUIAutomationElement_ **found) override
    {
        if (!found || !tt_mem_writable(found, sizeof *found)) return E_POINTER;
        *found = nullptr;
        if (!cond) return E_INVALIDARG;
        UiaSelfPin<ComElement> self_pin(this);
        auto *res = new (std::nothrow) std::vector<IUIAutomationElement_ *>();
        if (!res) return E_OUTOFMEMORY;
        tt::UnwindUndo res_undo(res, [](void *p) {
            auto *v = static_cast<std::vector<IUIAutomationElement_ *> *>(p);
            for (auto *e : *v) if (e) e->Release();
            delete v;
        });
        collect_matches(hnode_, scope, cond, true, 0, *res);
        res_undo.end();
        HRESULT hr = S_OK;
        if (!res->empty()) {
            IUIAutomationElement_ *el = (*res)[0];
            if (!uia_poke(found, el)) {
                for (auto *e : *res) if (e) e->Release();
                hr = E_POINTER;
            } else {
                for (size_t i = 1; i < res->size(); ++i) if ((*res)[i]) (*res)[i]->Release();
            }
        }
        delete res;
        return hr;
    }
    HRESULT WINAPI FindAll(int scope, IUIAutomationCondition_ *cond, IUIAutomationElementArray_ **found) override
    {
        if (!found || !tt_mem_writable(found, sizeof *found)) return E_POINTER;
        *found = nullptr;
        if (!cond) return E_INVALIDARG;
        UiaSelfPin<ComElement> self_pin(this);
        auto *res = new (std::nothrow) std::vector<IUIAutomationElement_ *>();
        if (!res) return E_OUTOFMEMORY;
        tt::UnwindUndo res_undo(res, [](void *p) {
            auto *v = static_cast<std::vector<IUIAutomationElement_ *> *>(p);
            for (auto *e : *v) if (e) e->Release();
            delete v;
        });
        collect_matches(hnode_, scope, cond, false, 0, *res);
        res_undo.end();
        IUIAutomationElementArray_ *arr = new (std::nothrow) ComElementArray(std::move(*res));
        if (!arr) { for (auto *e : *res) if (e) e->Release(); delete res; return E_OUTOFMEMORY; }
        delete res;
        if (!uia_poke(found, arr)) { arr->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI FindFirstBuildCache(int scope, IUIAutomationCondition_ *cond, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **found) override { return FindFirst(scope, cond, found); }
    HRESULT WINAPI FindAllBuildCache(int scope, IUIAutomationCondition_ *cond, IUIAutomationCacheRequest_ *, IUIAutomationElementArray_ **found) override { return FindAll(scope, cond, found); }
    HRESULT WINAPI BuildUpdatedCache(IUIAutomationCacheRequest_ *, IUIAutomationElement_ **updated) override
    {
        if (!updated || !tt_mem_writable(updated, sizeof *updated)) return E_POINTER;
        IUIAutomationElement_ *e = make_com_element_from_node(hnode_, is_v8_);
        if (!e) return E_OUTOFMEMORY;
        if (!uia_poke(updated, e)) { e->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetCurrentPropertyValue(int pid, VARIANT *v) override { return GetCurrentPropertyValueEx(pid, FALSE, v); }
    HRESULT WINAPI GetCurrentPropertyValueEx(int pid, BOOL ignoreDef, VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER;
        tt_VariantInit(v);
        if (pid < 30000) return E_INVALIDARG;
        UiaSelfPin<ComElement> self_pin(this);
        VARIANT tmp = {};
        tt_VariantInit(&tmp);
        HRESULT hr = tt_UiaGetPropertyValue(hnode_, pid, &tmp);
        if (hr != S_OK) return hr;
        constexpr VARTYPE ptr_vt = TT_64 ? VT_I8 : VT_I4;
        if (is_element_prop(pid) && tmp.vt == ptr_vt) {
            void *ch_hn = TT_64 ? (void *)(intptr_t)tmp.llVal : (void *)(intptr_t)tmp.lVal;
            IUIAutomationElement_ *el = ch_hn ? make_com_element_from_node(ch_hn, is_v8_) : nullptr;
            if (ch_hn) tt_UiaNodeRelease(ch_hn);
            tt_VariantInit(&tmp);
            if (!el) return ch_hn ? E_OUTOFMEMORY : S_OK;
            tmp.vt = VT_UNKNOWN;
            tmp.punkVal = static_cast<tt::IUnknown *>(el);
        } else if (is_element_array_prop(pid) && tmp.vt == (VARTYPE)(VT_ARRAY | VT_UNKNOWN) && tmp.parray) {
            SAFEARRAY *src_sa = tmp.parray;
            tmp.vt = VT_EMPTY;
            tmp.parray = nullptr;
            tt::UnwindUndo sa_u(src_sa, [](void *p) { if (p) sa_destroy(static_cast<SAFEARRAY *>(p)); });
            tt::Box<std::vector<IUIAutomationElement_ *>, drop_elem_vec> elems;
            if (!elems) { sa_u.end(); sa_destroy(src_sa); return E_OUTOFMEMORY; }
            LONG lb = 0, ub = -1;
            if (sa_get_lbound(src_sa, 1, &lb) == S_OK && sa_get_ubound(src_sa, 1, &ub) == S_OK && ub >= lb) {
                size_t count = (size_t)((int64_t)ub - (int64_t)lb + 1);
                for (size_t i = 0; i < count; ++i) {
                    LONG idx = lb + (LONG)i;
                    tt::IUnknown *ch_hn = nullptr;
                    if (sa_get_elem(src_sa, &idx, &ch_hn) == S_OK && ch_hn) {
                        if (IUIAutomationElement_ *el = make_com_element_from_node(ch_hn, is_v8_)) elems->push_back(el);
                        tt_UiaNodeRelease(ch_hn);
                    }
                }
            }
            sa_u.end();
            sa_destroy(src_sa);
            auto *arr = new (std::nothrow) ComElementArray(std::move(*elems));
            if (!arr) { drop_elem_vec(elems.p); return E_OUTOFMEMORY; }
            tmp.vt = VT_UNKNOWN;
            tmp.punkVal = static_cast<tt::IUnknown *>(arr);
        } else if (ignoreDef && tmp.vt == VT_EMPTY) {
            tmp.vt = VT_UNKNOWN;
            tmp.punkVal = static_cast<tt::IUnknown *>(&g_uia_not_supported);
        }
        if (!uia_poke(v, tmp)) {
            tt_VariantClear(&tmp);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI GetCachedPropertyValue(int pid, VARIANT *v) override { return GetCurrentPropertyValue(pid, v); }
    HRESULT WINAPI GetCachedPropertyValueEx(int pid, BOOL ign, VARIANT *v) override { return GetCurrentPropertyValueEx(pid, ign, v); }
    HRESULT WINAPI GetCurrentPatternAs(int pid, const GUID &riid, void **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return E_POINTER;
        *p = nullptr;
        const GUID *piid = tt_refiid_ptr(riid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        GUID iid = {};
        memcpy(&iid, piid, sizeof(GUID));
        IUnknown *unk = nullptr;
        HRESULT hr = GetCurrentPattern(pid, &unk);
        if (hr != S_OK || !unk) return hr;
        if (!tt_probe_com_slots(unk, {0})) { tt::com_release_safe(unk); return E_FAIL; }
        void *res = nullptr;
        {
            tt::UnwindUndo unk_undo(unk, [](void *u) { tt::com_release_safe(static_cast<IUnknown *>(u)); });
            { tt::AppCall app; hr = unk->QueryInterface(iid, &res); }
            unk_undo.end();
        }
        tt::com_release_safe(unk);
        if (hr >= 0 && !uia_poke(p, res)) {
            if (res) tt::com_release_safe(static_cast<IUnknown *>(res));
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI GetCachedPatternAs(int pid, const GUID &riid, void **p) override
    {
        return GetCurrentPatternAs(pid, riid, p);
    }
    HRESULT WINAPI GetCurrentPattern(int pid, IUnknown **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return E_POINTER;
        *p = nullptr;
        UiaSelfPin<ComElement> self_pin(this);
        UiaNode *n = acquire_node(hnode_);
        if (!n) return UIA_E_ELEMENTNOTAVAILABLE_;
        IRawElementProviderSimple_ *prov = nullptr;
        HWND h = nullptr;
        bool disc = false;
        snapshot_node_provider(n, &prov, &h, &disc);
        n->Release();
        if (disc || !prov) { tt::com_release_safe(prov); return disc ? UIA_E_ELEMENTNOTAVAILABLE_ : S_OK; }
        IUnknown *prov_pat = nullptr;
        HRESULT hr = E_FAIL;
        {
            tt::UnwindUndo prov_undo(prov, uia_unwind_release);
            if (tt_probe_com_slots(prov, {4})) { tt::AppCall app; hr = prov->GetPatternProvider(pid, &prov_pat); }
            tt::UnwindUndo pat_undo((hr == S_OK && prov_pat) ? prov_pat : nullptr, uia_unwind_release);
            prov_undo.end();
            tt::com_release_safe(prov);
            pat_undo.end();
        }
        if (hr != S_OK || !prov_pat) return hr;
        IUnknown *wrapped = nullptr;
        hr = tt_uia::wrap_pattern_provider(pid, prov_pat, is_v8_, &wrapped);
        if (hr == S_OK && !uia_poke(p, wrapped)) {
            tt::com_release_safe(wrapped);
            return E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI GetCachedPattern(int pid, IUnknown **p) override { return GetCurrentPattern(pid, p); }
    HRESULT WINAPI GetCachedParent(IUIAutomationElement_ **p) override
    {
        if (!p || !tt_mem_writable(p, sizeof *p)) return E_POINTER;
        if (cached_parent_) cached_parent_->AddRef();
        *p = cached_parent_;
        return S_OK;
    }
    HRESULT WINAPI GetCachedChildren(IUIAutomationElementArray_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c) || !tt_poke_zero(c, sizeof *c)) return E_POINTER;
        IUIAutomationElementArray_ *a = new (std::nothrow) ComElementArray({});
        if (!a) return E_OUTOFMEMORY;
        if (!uia_poke(c, a)) { a->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_CurrentProcessId(int *r) override { return get_int_prop(PROP_ProcessId, r); }
    HRESULT WINAPI get_CurrentControlType(int *r) override { return get_int_prop(PROP_ControlType, r, CT_Custom); }
    HRESULT WINAPI get_CurrentLocalizedControlType(BSTR *r) override { return get_bstr_prop(PROP_LocalizedControlType, r); }
    HRESULT WINAPI get_CurrentName(BSTR *r) override { return get_bstr_prop(PROP_Name, r); }
    HRESULT WINAPI get_CurrentAcceleratorKey(BSTR *r) override { return get_bstr_prop(PROP_AcceleratorKey, r); }
    HRESULT WINAPI get_CurrentAccessKey(BSTR *r) override { return get_bstr_prop(PROP_AccessKey, r); }
    HRESULT WINAPI get_CurrentHasKeyboardFocus(BOOL *r) override { return get_bool_prop(PROP_HasKeyboardFocus, r); }
    HRESULT WINAPI get_CurrentIsKeyboardFocusable(BOOL *r) override { return get_bool_prop(PROP_IsKeyboardFocusable, r); }
    HRESULT WINAPI get_CurrentIsEnabled(BOOL *r) override { return get_bool_prop(PROP_IsEnabled, r, TRUE); }
    HRESULT WINAPI get_CurrentAutomationId(BSTR *r) override { return get_bstr_prop(PROP_AutomationId, r); }
    HRESULT WINAPI get_CurrentClassName(BSTR *r) override { return get_bstr_prop(PROP_ClassName, r); }
    HRESULT WINAPI get_CurrentHelpText(BSTR *r) override { return get_bstr_prop(PROP_HelpText, r); }
    HRESULT WINAPI get_CurrentCulture(int *r) override { return get_int_prop(PROP_Culture, r); }
    HRESULT WINAPI get_CurrentIsControlElement(BOOL *r) override { return get_bool_prop(PROP_IsControlElement, r, TRUE); }
    HRESULT WINAPI get_CurrentIsContentElement(BOOL *r) override { return get_bool_prop(PROP_IsContentElement, r, TRUE); }
    HRESULT WINAPI get_CurrentIsPassword(BOOL *r) override { return get_bool_prop(PROP_IsPassword, r); }
    HRESULT WINAPI get_CurrentNativeWindowHandle(void **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        int hw = 0;
        HRESULT hr = get_int_prop(PROP_NativeWindowHandle, &hw);
        void *res = (void *)(intptr_t)hw;
        if (!uia_poke(r, res)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI get_CurrentItemType(BSTR *r) override { return get_bstr_prop(PROP_ItemType, r); }
    HRESULT WINAPI get_CurrentIsOffscreen(BOOL *r) override { return get_bool_prop(PROP_IsOffscreen, r); }
    HRESULT WINAPI get_CurrentOrientation(int *r) override { return get_int_prop(PROP_Orientation, r); }
    HRESULT WINAPI get_CurrentFrameworkId(BSTR *r) override { return get_bstr_prop(PROP_FrameworkId, r); }
    HRESULT WINAPI get_CurrentIsRequiredForForm(BOOL *r) override { return get_bool_prop(PROP_IsRequiredForForm, r); }
    HRESULT WINAPI get_CurrentItemStatus(BSTR *r) override { return get_bstr_prop(PROP_ItemStatus, r); }
    HRESULT WINAPI get_CurrentBoundingRectangle(RECT *r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        RECT rc = {};
        VARIANT v = {};
        if (tt_UiaGetPropertyValue(hnode_, PROP_BoundingRectangle, &v) == S_OK &&
            v.vt == (VT_ARRAY | VT_R8) && v.parray) {
            size_t cnt = 0;
            if (sa_validate_1d(v.parray, sizeof(double), VT_R8, false, 16, &cnt, nullptr) && cnt >= 4) {
                double *d = nullptr;
                if (sa_access(v.parray, (void **)&d) == S_OK && d) {
                    rc.left = clamp_coord_long(d[0]);
                    rc.top = clamp_coord_long(d[1]);
                    rc.right = clamp_coord_long(d[0] + d[2]);
                    rc.bottom = clamp_coord_long(d[1] + d[3]);
                    sa_unaccess(v.parray);
                }
            }
        }
        tt_VariantClear(&v);
        if (!uia_poke(r, rc)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_CurrentLabeledBy(IUIAutomationElement_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = nullptr;
        VARIANT v = {};
        IUIAutomationElement_ *res = nullptr;
        if (GetCurrentPropertyValue(PROP_LabeledBy, &v) == S_OK) {
            if (v.vt == VT_UNKNOWN && v.punkVal) {
                IUnknown *punk = v.punkVal;
                v.vt = VT_EMPTY; v.punkVal = nullptr;
                tt::UnwindUndo punk_undo(punk, [](void *u) { tt::com_release_safe(static_cast<IUnknown *>(u)); });
                if (tt_probe_com_slots(punk, {0}))
                    uia_qi_local(punk, IID_IUIAutomationElement_, &res);
                punk_undo.end();
                tt::com_release_safe(punk);
            } else {
                tt_VariantClear(&v);
            }
        }
        if (res && !uia_poke(r, res)) {
            tt::com_release_safe(res);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_CurrentAriaRole(BSTR *r) override { return get_bstr_prop(PROP_AriaRole, r); }
    HRESULT WINAPI get_CurrentAriaProperties(BSTR *r) override { return get_bstr_prop(PROP_AriaProperties, r); }
    HRESULT WINAPI get_CurrentIsDataValidForForm(BOOL *r) override { return get_bool_prop(PROP_IsDataValidForForm, r, TRUE); }
    WINAPI HRESULT get_elem_array_prop(int pid, IUIAutomationElementArray_ **r)
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = nullptr;
        VARIANT v = {};
        IUIAutomationElementArray_ *res = nullptr;
        if (GetCurrentPropertyValue(pid, &v) == S_OK) {
            if (v.vt == VT_UNKNOWN && v.punkVal) {
                IUnknown *punk = v.punkVal;
                v.vt = VT_EMPTY; v.punkVal = nullptr;
                tt::UnwindUndo punk_undo(punk, [](void *u) { tt::com_release_safe(static_cast<IUnknown *>(u)); });
                if (tt_probe_com_slots(punk, {0}))
                    uia_qi_local(punk, IID_IUIAutomationElementArray_, &res);
                punk_undo.end();
                tt::com_release_safe(punk);
            } else {
                tt_VariantClear(&v);
            }
        }
        if (!res) res = new (std::nothrow) ComElementArray({});
        if (!res) return E_OUTOFMEMORY;
        if (!uia_poke(r, res)) {
            tt::com_release_safe(res);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI get_CurrentControllerFor(IUIAutomationElementArray_ **r) override { return get_elem_array_prop(30104, r); }
    HRESULT WINAPI get_CurrentDescribedBy(IUIAutomationElementArray_ **r) override { return get_elem_array_prop(30105, r); }
    HRESULT WINAPI get_CurrentFlowsTo(IUIAutomationElementArray_ **r) override { return get_elem_array_prop(30106, r); }
    HRESULT WINAPI get_CurrentProviderDescription(BSTR *r) override { return get_bstr_prop(PROP_ProviderDescription, r); }
    /* Cached getters delegate to Current */
    HRESULT WINAPI get_CachedProcessId(int *r) override { return get_CurrentProcessId(r); }
    HRESULT WINAPI get_CachedControlType(int *r) override { return get_CurrentControlType(r); }
    HRESULT WINAPI get_CachedLocalizedControlType(BSTR *r) override { return get_CurrentLocalizedControlType(r); }
    HRESULT WINAPI get_CachedName(BSTR *r) override { return get_CurrentName(r); }
    HRESULT WINAPI get_CachedAcceleratorKey(BSTR *r) override { return get_CurrentAcceleratorKey(r); }
    HRESULT WINAPI get_CachedAccessKey(BSTR *r) override { return get_CurrentAccessKey(r); }
    HRESULT WINAPI get_CachedHasKeyboardFocus(BOOL *r) override { return get_CurrentHasKeyboardFocus(r); }
    HRESULT WINAPI get_CachedIsKeyboardFocusable(BOOL *r) override { return get_CurrentIsKeyboardFocusable(r); }
    HRESULT WINAPI get_CachedIsEnabled(BOOL *r) override { return get_CurrentIsEnabled(r); }
    HRESULT WINAPI get_CachedAutomationId(BSTR *r) override { return get_CurrentAutomationId(r); }
    HRESULT WINAPI get_CachedClassName(BSTR *r) override { return get_CurrentClassName(r); }
    HRESULT WINAPI get_CachedHelpText(BSTR *r) override { return get_CurrentHelpText(r); }
    HRESULT WINAPI get_CachedCulture(int *r) override { return get_CurrentCulture(r); }
    HRESULT WINAPI get_CachedIsControlElement(BOOL *r) override { return get_CurrentIsControlElement(r); }
    HRESULT WINAPI get_CachedIsContentElement(BOOL *r) override { return get_CurrentIsContentElement(r); }
    HRESULT WINAPI get_CachedIsPassword(BOOL *r) override { return get_CurrentIsPassword(r); }
    HRESULT WINAPI get_CachedNativeWindowHandle(void **r) override { return get_CurrentNativeWindowHandle(r); }
    HRESULT WINAPI get_CachedItemType(BSTR *r) override { return get_CurrentItemType(r); }
    HRESULT WINAPI get_CachedIsOffscreen(BOOL *r) override { return get_CurrentIsOffscreen(r); }
    HRESULT WINAPI get_CachedOrientation(int *r) override { return get_CurrentOrientation(r); }
    HRESULT WINAPI get_CachedFrameworkId(BSTR *r) override { return get_CurrentFrameworkId(r); }
    HRESULT WINAPI get_CachedIsRequiredForForm(BOOL *r) override { return get_CurrentIsRequiredForForm(r); }
    HRESULT WINAPI get_CachedItemStatus(BSTR *r) override { return get_CurrentItemStatus(r); }
    HRESULT WINAPI get_CachedBoundingRectangle(RECT *r) override { return get_CurrentBoundingRectangle(r); }
    HRESULT WINAPI get_CachedLabeledBy(IUIAutomationElement_ **r) override { return get_CurrentLabeledBy(r); }
    HRESULT WINAPI get_CachedAriaRole(BSTR *r) override { return get_CurrentAriaRole(r); }
    HRESULT WINAPI get_CachedAriaProperties(BSTR *r) override { return get_CurrentAriaProperties(r); }
    HRESULT WINAPI get_CachedIsDataValidForForm(BOOL *r) override { return get_CurrentIsDataValidForForm(r); }
    HRESULT WINAPI get_CachedControllerFor(IUIAutomationElementArray_ **r) override { return get_CurrentControllerFor(r); }
    HRESULT WINAPI get_CachedDescribedBy(IUIAutomationElementArray_ **r) override { return get_CurrentDescribedBy(r); }
    HRESULT WINAPI get_CachedFlowsTo(IUIAutomationElementArray_ **r) override { return get_CurrentFlowsTo(r); }
    HRESULT WINAPI get_CachedProviderDescription(BSTR *r) override { return get_CurrentProviderDescription(r); }
    HRESULT WINAPI GetClickablePoint(POINT *pt, BOOL *got) override
    {
        if (!pt || !got || !tt_mem_writable(pt, sizeof *pt) || !tt_mem_writable(got, sizeof *got)) return E_POINTER;
        RECT rc = {};
        get_CurrentBoundingRectangle(&rc);
        POINT out_pt = { 0, 0 };
        BOOL out_got = FALSE;
        if (rc.right > rc.left && rc.bottom > rc.top) {
            out_pt.x = (LONG)(((int64_t)rc.left + (int64_t)rc.right) / 2);
            out_pt.y = (LONG)(((int64_t)rc.top + (int64_t)rc.bottom) / 2);
            out_got = TRUE;
        }
        if (!uia_poke(pt, out_pt) || !uia_poke(got, out_got)) return E_POINTER;
        return S_OK;
    }
    /* IUIAutomationElement2 methods */
    HRESULT WINAPI get_CurrentOptimizeForVisualContent(BOOL *r) override { return get_bool_prop(30111 /* UIA_OptimizeForVisualContentPropertyId */, r, FALSE); }
    HRESULT WINAPI get_CachedOptimizeForVisualContent(BOOL *r) override { return get_CurrentOptimizeForVisualContent(r); }
    HRESULT WINAPI get_CurrentLiveSetting(int *r) override { return get_int_prop(30135 /* UIA_LiveSettingPropertyId */, r, 0); }
    HRESULT WINAPI get_CachedLiveSetting(int *r) override { return get_CurrentLiveSetting(r); }
    HRESULT WINAPI get_CurrentFlowsFrom(IUIAutomationElementArray_ **r) override
    {
        return get_elem_array_prop(30148 /* UIA_FlowsFromPropertyId */, r);
    }
    HRESULT WINAPI get_CachedFlowsFrom(IUIAutomationElementArray_ **r) override { return get_CurrentFlowsFrom(r); }
    /* IUIAutomationElement3 methods */
    HRESULT WINAPI ShowContextMenu() override
    {
        UiaNode *n = acquire_node(hnode_);
        if (!n) return UIA_E_ELEMENTNOTAVAILABLE_;
        IRawElementProviderSimple_ *p = nullptr;
        HWND h = nullptr;
        bool disc = false;
        snapshot_node_provider(n, &p, &h, &disc);
        n->Release();
        if (disc) { tt::com_release_safe(p); return UIA_E_ELEMENTNOTAVAILABLE_; }
        HRESULT hr = UIA_E_NOTSUPPORTED_;
        if (p) {
            tt::UnwindUndo p_undo(p, uia_unwind_release);
            if (tt_probe_com_slots(p, {0})) {
                IRawElementProviderSimple2_ *p2 = nullptr;
                HRESULT qhr = uia_qi_local(p, IID_IRawElementProviderSimple2_, &p2);
                if (qhr == S_OK && p2) {
                    tt::UnwindUndo p2_undo(p2, uia_unwind_release);
                    if (tt_probe_com_slots(p2, {7})) { tt::AppCall app; hr = p2->ShowContextMenu(); }
                    p2_undo.end();
                    tt::com_release_safe(p2);
                }
            }
            p_undo.end();
            tt::com_release_safe(p);
        }
        return hr;
    }
    HRESULT WINAPI get_CurrentIsPeripheral(BOOL *r) override { return get_bool_prop(30150, r, FALSE); }
    HRESULT WINAPI get_CachedIsPeripheral(BOOL *r) override { return get_CurrentIsPeripheral(r); }
    /* IUIAutomationElement4 methods */
    HRESULT WINAPI get_CurrentPositionInSet(int *r) override { return get_int_prop(30152, r, 0); }
    HRESULT WINAPI get_CurrentSizeOfSet(int *r) override { return get_int_prop(30153, r, 0); }
    HRESULT WINAPI get_CurrentLevel(int *r) override { return get_int_prop(30154, r, 0); }
    HRESULT WINAPI get_CurrentAnnotationTypes(SAFEARRAY **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = nullptr;
        VARIANT v = {};
        HRESULT hr = tt_UiaGetPropertyValue(hnode_, 30155, &v);
        if (hr < 0) return hr;
        if (v.vt == (VARTYPE)(VT_ARRAY | VT_I4) && v.parray) {
            SAFEARRAY *sa = v.parray;
            if (!uia_poke(r, sa)) { tt_VariantClear(&v); return E_POINTER; }
            return S_OK;
        }
        tt_VariantClear(&v);
        SAFEARRAY *sa = sa_create_vec(VT_I4, 0, 0);
        if (!sa) return E_OUTOFMEMORY;
        if (!uia_poke(r, sa)) { sa_destroy(sa); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_CurrentAnnotationObjects(IUIAutomationElementArray_ **r) override { return get_elem_array_prop(30156, r); }
    HRESULT WINAPI get_CachedPositionInSet(int *r) override { return get_CurrentPositionInSet(r); }
    HRESULT WINAPI get_CachedSizeOfSet(int *r) override { return get_CurrentSizeOfSet(r); }
    HRESULT WINAPI get_CachedLevel(int *r) override { return get_CurrentLevel(r); }
    HRESULT WINAPI get_CachedAnnotationTypes(SAFEARRAY **r) override { return get_CurrentAnnotationTypes(r); }
    HRESULT WINAPI get_CachedAnnotationObjects(IUIAutomationElementArray_ **r) override { return get_CurrentAnnotationObjects(r); }
    /* IUIAutomationElement5 methods */
    HRESULT WINAPI get_CurrentLandmarkType(int *r) override { return get_int_prop(30157, r, 0); }
    HRESULT WINAPI get_CurrentLocalizedLandmarkType(BSTR *r) override { return get_bstr_prop(30158, r); }
    HRESULT WINAPI get_CachedLandmarkType(int *r) override { return get_CurrentLandmarkType(r); }
    HRESULT WINAPI get_CachedLocalizedLandmarkType(BSTR *r) override { return get_CurrentLocalizedLandmarkType(r); }
    /* IUIAutomationElement6 methods */
    HRESULT WINAPI get_CurrentFullDescription(BSTR *r) override { return get_bstr_prop(30159, r); }
    HRESULT WINAPI get_CachedFullDescription(BSTR *r) override { return get_CurrentFullDescription(r); }
    /* IUIAutomationElement7 methods */
    HRESULT WINAPI FindFirstWithOptions(int scope, IUIAutomationCondition_ *cond, int traversalOptions,
                                        IUIAutomationElement_ *root, IUIAutomationElement_ **found) override
    {
        if (!found || !tt_mem_writable(found, sizeof *found)) return E_POINTER;
        *found = nullptr;
        if (!cond) return E_INVALIDARG;
        UiaSelfPin<ComElement> self_pin(this);
        void *start = hnode_;
        UiaNode *root_n = root ? acquire_node_from_com_element(root) : nullptr;
        if (root && !root_n) return E_INVALIDARG;
        tt::UnwindUndo rn_u(root_n, uia_unwind_node);
        if (root_n) start = static_cast<void *>(root_n);
        tt::Box<std::vector<IUIAutomationElement_ *>, drop_elem_vec> res;
        if (!res) { rn_u.end(); if (root_n) root_n->Release(); return E_OUTOFMEMORY; }
        bool reverse = (traversalOptions & 2 /* LastToFirstOrder */) != 0;
        collect_matches(start, scope, cond, !reverse, 0, *res);
        rn_u.end();
        if (root_n) root_n->Release();
        if (!res->empty()) {
            size_t pick = reverse ? (res->size() - 1) : 0;
            IUIAutomationElement_ *el = (*res)[pick];
            bool ok = uia_poke(found, el);
            if (ok) (*res)[pick] = nullptr;
            drop_elem_vec(res.p);
            if (!ok) return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI FindAllWithOptions(int scope, IUIAutomationCondition_ *cond, int traversalOptions,
                                      IUIAutomationElement_ *root, IUIAutomationElementArray_ **found) override
    {
        if (!found || !tt_mem_writable(found, sizeof *found)) return E_POINTER;
        *found = nullptr;
        if (!cond) return E_INVALIDARG;
        UiaSelfPin<ComElement> self_pin(this);
        void *start = hnode_;
        UiaNode *root_n = root ? acquire_node_from_com_element(root) : nullptr;
        if (root && !root_n) return E_INVALIDARG;
        tt::UnwindUndo rn_u(root_n, uia_unwind_node);
        if (root_n) start = static_cast<void *>(root_n);
        tt::Box<std::vector<IUIAutomationElement_ *>, drop_elem_vec> res;
        if (!res) { rn_u.end(); if (root_n) root_n->Release(); return E_OUTOFMEMORY; }
        collect_matches(start, scope, cond, false, 0, *res);
        rn_u.end();
        if (root_n) root_n->Release();
        if (traversalOptions & 2 /* LastToFirstOrder */) std::reverse(res->begin(), res->end());
        IUIAutomationElementArray_ *arr = new (std::nothrow) ComElementArray(std::move(*res));
        if (!arr) { drop_elem_vec(res.p); return E_OUTOFMEMORY; }
        if (!uia_poke(found, arr)) { arr->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI FindFirstWithOptionsBuildCache(int scope, IUIAutomationCondition_ *cond, IUIAutomationCacheRequest_ *,
                                                  int traversalOptions, IUIAutomationElement_ *root,
                                                  IUIAutomationElement_ **found) override
    {
        return FindFirstWithOptions(scope, cond, traversalOptions, root, found);
    }
    HRESULT WINAPI FindAllWithOptionsBuildCache(int scope, IUIAutomationCondition_ *cond, IUIAutomationCacheRequest_ *,
                                                int traversalOptions, IUIAutomationElement_ *root,
                                                IUIAutomationElementArray_ **found) override
    {
        return FindAllWithOptions(scope, cond, traversalOptions, root, found);
    }
    HRESULT WINAPI GetCurrentMetadataValue(int targetId, int metadataId, VARIANT *returnVal) override
    {
        if (!returnVal || !tt_mem_writable(returnVal, sizeof *returnVal)) return E_POINTER;
        tt_VariantInit(returnVal);
        UiaNode *n = acquire_node(hnode_);
        if (!n) return UIA_E_ELEMENTNOTAVAILABLE_;
        IRawElementProviderSimple_ *p = nullptr;
        HWND h = nullptr;
        bool disc = false;
        snapshot_node_provider(n, &p, &h, &disc);
        n->Release();
        if (disc) { tt::com_release_safe(p); return UIA_E_ELEMENTNOTAVAILABLE_; }
        HRESULT hr = UIA_E_NOTSUPPORTED_;
        if (p) {
            tt::UnwindUndo p_undo(p, uia_unwind_release);
            if (tt_probe_com_slots(p, {0})) {
                IRawElementProviderSimple3_ *p3 = nullptr;
                HRESULT qhr = uia_qi_local(p, IID_IRawElementProviderSimple3_, &p3);
                if (qhr == S_OK && p3) {
                    tt::UnwindUndo p3_undo(p3, uia_unwind_release);
                    if (tt_probe_com_slots(p3, {8})) { tt::AppCall app; hr = p3->GetMetadataValue(targetId, metadataId, returnVal); }
                    p3_undo.end();
                    tt::com_release_safe(p3);
                }
            }
            p_undo.end();
            tt::com_release_safe(p);
        }
        return hr;
    }
    /* IUIAutomationElement8 methods */
    HRESULT WINAPI get_CurrentHeadingLevel(int *r) override { return get_int_prop(30173, r, 80050); }
    HRESULT WINAPI get_CachedHeadingLevel(int *r) override { return get_CurrentHeadingLevel(r); }
    /* IUIAutomationElement9 methods */
    HRESULT WINAPI get_CurrentIsDialog(BOOL *r) override { return get_bool_prop(30174, r, FALSE); }
    HRESULT WINAPI get_CachedIsDialog(BOOL *r) override { return get_CurrentIsDialog(r); }
};

static IUIAutomationElement_ *make_com_element_from_node(void *hnode, bool is_v8)
{
    return hnode ? new (std::nothrow) ComElement(hnode, is_v8) : nullptr;
}

/* Safely acquire a refcounted UiaNode* from a COM IUIAutomationElement* under g_uia_lock */
static UiaNode *acquire_node_from_com_element(IUIAutomationElement_ *el)
{
    if (!el) return nullptr;
    UiaNode *node = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    if (g_live_elements.find(el) != g_live_elements.end()) {
        UiaNode *cand = static_cast<UiaNode *>(static_cast<ComElement *>(el)->hnode());
        if (cand && g_live_nodes.find(cand) != g_live_nodes.end()) {
            cand->addref_internal();
            node = cand;
        }
    }
    pthread_mutex_unlock(&g_uia_lock);
    return node;
}

} // namespace

#include "uia_patterns.inc"

namespace tt_uia {

static IUIAutomationElementArray_ *uia_make_elem_array(std::vector<IUIAutomationElement_ *> &&elems)
{
    return new (std::nothrow) ComElementArray(std::move(elems));
}

static IUIAutomationElement_ *uia_wrap_raw_prov(IRawElementProviderSimple_ *prov, bool is_v8)
{
    if (!prov) return nullptr;
    void *hn = nullptr;
    if (tt_UiaNodeFromProvider(prov, &hn) < 0 || !hn) return nullptr;
    IUIAutomationElement_ *el = make_com_element_from_node(hn, is_v8);
    tt_UiaNodeRelease(hn);
    return el;
}

static IRawElementProviderSimple_ *uia_extract_raw_prov(IUIAutomationElement_ *el)
{
    UiaNode *n = acquire_node_from_com_element(el);
    if (!n) return nullptr;
    IRawElementProviderSimple_ *p = nullptr;
    HWND h = nullptr;
    bool disc = false;
    snapshot_node_provider(n, &p, &h, &disc);
    n->Release();
    if (disc) { tt::com_release_safe(p); return nullptr; }
    return p;
}

} // namespace tt_uia

namespace {

class ComTreeWalker final : public tt::Com<ComTreeWalker, IUIAutomationTreeWalker_> {
    IUIAutomationCondition_ *cond_;
    bool is_v8_ = false;
    WINAPI HRESULT nav_dir(IUIAutomationElement_ *el, int dir, IUIAutomationElement_ **out)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!el) return E_INVALIDARG;
        UiaSelfPin<ComTreeWalker> self_pin(this);
        UiaNode *hn = acquire_node_from_com_element(el);
        if (!hn) return E_INVALIDARG;
        void *next = nullptr;
        {
            tt::UnwindUndo hn_undo(hn, [](void *p) { static_cast<UiaNode *>(p)->Release(); });
            next = navigate_one_step(static_cast<void *>(hn), dir);
            hn_undo.end();
        }
        hn->Release();
        tt::UnwindUndo next_undo(next, [](void *p) { if (p) tt_UiaNodeRelease(p); });
        auto *seen = new (std::nothrow) std::unordered_set<UiaNodeKey, UiaNodeKeyHash>();
        if (!seen) { next_undo.end(); if (next) tt_UiaNodeRelease(next); return E_OUTOFMEMORY; }
        tt::UnwindUndo seen_undo(seen, [](void *p) { delete static_cast<std::unordered_set<UiaNodeKey, UiaNodeKeyHash> *>(p); });
        while (next) {
            UiaNodeKey k = uia_node_key(next);
            if ((k.prov || k.hwnd) && !seen->insert(k).second) break;
            if (eval_com_condition(next, cond_, 0)) {
                IUIAutomationElement_ *res = make_com_element_from_node(next, is_v8_);
                seen_undo.end();
                delete seen;
                next_undo.held(nullptr);
                tt_UiaNodeRelease(next);
                if (!res) return E_OUTOFMEMORY;
                if (!uia_poke(out, res)) { res->Release(); return E_POINTER; }
                return S_OK;
            }
            int step = (dir == Nav_FirstChild) ? Nav_NextSibling : (dir == Nav_LastChild ? Nav_PreviousSibling : dir);
            void *adv = navigate_one_step(next, step);
            next_undo.held(adv);
            tt_UiaNodeRelease(next);
            next = adv;
        }
        seen_undo.end();
        delete seen;
        next_undo.end();
        if (next) tt_UiaNodeRelease(next);
        return S_OK;
    }
    LONG own_refs_ = 1;
public:
    explicit ComTreeWalker(IUIAutomationCondition_ *c, bool is_v8 = false) : cond_(nullptr), is_v8_(is_v8)
    {
        if (c) {
            tt::UnwindUndo self_u(this, destroy);
            if (tt::com_addref_safe(c)) cond_ = c;
            self_u.end();
        }
    }
    ~ComTreeWalker() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<ComTreeWalker *>(p);
        if (!self || tt_unwind_ending) return;
        IUIAutomationCondition_ *c = self->cond_;
        self->cond_ = nullptr;
        delete self;
        if (c) tt::com_release_safe(c);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        return qi(iid, out, { &IID_IUIAutomationTreeWalker_ });
    }
    HRESULT WINAPI GetParentElement(IUIAutomationElement_ *el, IUIAutomationElement_ **p) override { return nav_dir(el, Nav_Parent, p); }
    HRESULT WINAPI GetFirstChildElement(IUIAutomationElement_ *el, IUIAutomationElement_ **p) override { return nav_dir(el, Nav_FirstChild, p); }
    HRESULT WINAPI GetLastChildElement(IUIAutomationElement_ *el, IUIAutomationElement_ **p) override { return nav_dir(el, Nav_LastChild, p); }
    HRESULT WINAPI GetNextSiblingElement(IUIAutomationElement_ *el, IUIAutomationElement_ **p) override { return nav_dir(el, Nav_NextSibling, p); }
    HRESULT WINAPI GetPreviousSiblingElement(IUIAutomationElement_ *el, IUIAutomationElement_ **p) override { return nav_dir(el, Nav_PreviousSibling, p); }
    HRESULT WINAPI NormalizeElement(IUIAutomationElement_ *el, IUIAutomationElement_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!el || !tt::com_addref_safe(el)) return E_INVALIDARG;
        if (!uia_poke(out, el)) { tt::com_release_safe(el); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetParentElementBuildCache(IUIAutomationElement_ *el, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **p) override { return GetParentElement(el, p); }
    HRESULT WINAPI GetFirstChildElementBuildCache(IUIAutomationElement_ *el, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **p) override { return GetFirstChildElement(el, p); }
    HRESULT WINAPI GetLastChildElementBuildCache(IUIAutomationElement_ *el, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **p) override { return GetLastChildElement(el, p); }
    HRESULT WINAPI GetNextSiblingElementBuildCache(IUIAutomationElement_ *el, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **p) override { return GetNextSiblingElement(el, p); }
    HRESULT WINAPI GetPreviousSiblingElementBuildCache(IUIAutomationElement_ *el, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **p) override { return GetPreviousSiblingElement(el, p); }
    HRESULT WINAPI NormalizeElementBuildCache(IUIAutomationElement_ *el, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **out) override { return NormalizeElement(el, out); }
    HRESULT WINAPI get_Condition(IUIAutomationCondition_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_POINTER;
        *c = nullptr;
        UiaSelfPin<ComTreeWalker> self_pin(this);
        IUIAutomationCondition_ *cond = cond_;
        if (cond && tt::com_addref_safe(cond)) {
            if (!uia_poke(c, cond)) { tt::com_release_safe(cond); return E_POINTER; }
        }
        return S_OK;
    }
};

class CUIAutomationImpl final : public tt::Com<CUIAutomationImpl, IUIAutomation6_> {
    bool is_v8_;
    BOOL auto_set_focus_ = TRUE;
    DWORD conn_timeout_ = 2000;
    DWORD tx_timeout_ = 20000;
    int conn_recovery_ = 0;
    int coalesce_events_ = 0;
    pthread_mutex_t map_mu_ = PTHREAD_MUTEX_INITIALIZER;
    ComProxyFactoryMapping *proxy_map_ = nullptr;

    static bool capture_com_element_root(IUIAutomationElement_ *el, UiaEventSub *sub)
    {
        UiaNode *n = acquire_node_from_com_element(el);
        if (!n) return true;
        IRawElementProviderSimple_ *p = nullptr;
        bool disc = false;
        snapshot_node_provider(n, &p, &sub->root_hwnd, &disc);
        n->Release();
        bool ok = true;
        if (p) {
            tt::UnwindUndo p_undo(p, uia_unwind_release);
            if (query_provider_runtime_id(p, sub->root_rt_id))
                sub->root_prov_holder = ProviderHolder::create(p);
            p_undo.end();
            tt::com_release_safe(p);
            if (!sub->root_prov_holder) ok = false;
        }
        return ok;
    }
    static bool sub_matches_element(const UiaEventSub *sub, HWND el_hwnd, IRawElementProviderSimple_ *el_prov)
    {
        if (!el_hwnd && !el_prov) return true;
        if (el_prov && sub->root_prov_holder && sub->root_prov_holder->prov == el_prov) return true;
        if (el_hwnd && sub->root_hwnd == el_hwnd) return true;
        return !sub->root_hwnd && !sub->root_prov_holder;
    }
public:
    explicit CUIAutomationImpl(bool v8) : is_v8_(v8) {}
    ~CUIAutomationImpl()
    {
        if (proxy_map_) proxy_map_->Release();
        pthread_mutex_destroy(&map_mu_);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        HRESULT hr = is_v8_
            ? qi(iid, out, { &IID_IUIAutomation_, &IID_IUIAutomation2_, &IID_IUIAutomation3_,
                             &IID_IUIAutomation4_, &IID_IUIAutomation5_, &IID_IUIAutomation6_ })
            : qi(iid, out, { &IID_IUIAutomation_ });
        return hr == E_NOINTERFACE ? tt_com_qi_ftm(this, iid, out) : hr;
    }
    HRESULT WINAPI CompareElements(IUIAutomationElement_ *el1, IUIAutomationElement_ *el2, BOOL *areSame) override
    {
        if (!areSame || !tt_mem_writable(areSame, sizeof *areSame)) return E_POINTER;
        *areSame = FALSE;
        if (!el1 || !el2) return E_POINTER;
        if (!tt_probe_com_iface(el1, 5, true) || !tt_probe_com_iface(el2, 5, true)) return E_INVALIDARG;
        SAFEARRAY *r1 = nullptr, *r2 = nullptr;
        { tt::AppCall app; el1->GetRuntimeId(&r1); }
        tt::UnwindUndo r1_u(r1, [](void *p) { if (p) sa_destroy(static_cast<SAFEARRAY *>(p)); });
        { tt::AppCall app; el2->GetRuntimeId(&r2); }
        BOOL same = (r1 && r2 && compare_int_safearrays(r1, r2)) ? TRUE : FALSE;
        r1_u.end();
        if (r1) sa_destroy(r1);
        if (r2) sa_destroy(r2);
        return uia_poke(areSame, same) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI CompareRuntimeIds(SAFEARRAY *r1, SAFEARRAY *r2, BOOL *areSame) override
    {
        if (!areSame || !tt_mem_writable(areSame, sizeof *areSame)) return E_POINTER;
        *areSame = compare_int_safearrays(r1, r2) ? TRUE : FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetRootElement(IUIAutomationElement_ **root) override
    {
        if (!root || !tt_mem_writable(root, sizeof *root)) return E_POINTER;
        *root = nullptr;
        void *hn = nullptr;
        HRESULT hr = tt_UiaGetRootNode(&hn);
        if (hr < 0 || !hn) return hr < 0 ? hr : E_FAIL;
        IUIAutomationElement_ *res = make_com_element_from_node(hn, is_v8_);
        tt_UiaNodeRelease(hn);
        if (!res) return E_OUTOFMEMORY;
        if (!uia_poke(root, res)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI ElementFromHandle(void *hwnd, IUIAutomationElement_ **el) override
    {
        if (!el || !tt_mem_writable(el, sizeof *el)) return E_POINTER;
        *el = nullptr;
        if (!is_valid_hwnd((HWND)hwnd)) return UIA_E_ELEMENTNOTAVAILABLE_;
        void *hn = nullptr;
        HRESULT hr = tt_UiaNodeFromHandle((HWND)hwnd, &hn);
        if (hr < 0 || !hn) return hr < 0 ? hr : E_FAIL;
        IUIAutomationElement_ *res = make_com_element_from_node(hn, is_v8_);
        tt_UiaNodeRelease(hn);
        if (!res) return E_OUTOFMEMORY;
        if (!uia_poke(el, res)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI ElementFromPoint(POINT pt, IUIAutomationElement_ **el) override
    {
        HWND h = window_from_point(pt);
        if (!h) h = get_desktop_hwnd();
        return ElementFromHandle(h, el);
    }
    HRESULT WINAPI GetFocusedElement(IUIAutomationElement_ **el) override
    {
        HWND h = get_focus_hwnd();
        if (!h) h = get_desktop_hwnd();
        return ElementFromHandle(h, el);
    }
    HRESULT WINAPI GetRootElementBuildCache(IUIAutomationCacheRequest_ *, IUIAutomationElement_ **r) override { return GetRootElement(r); }
    HRESULT WINAPI ElementFromHandleBuildCache(void *h, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **el) override { return ElementFromHandle(h, el); }
    HRESULT WINAPI ElementFromPointBuildCache(POINT pt, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **el) override { return ElementFromPoint(pt, el); }
    HRESULT WINAPI GetFocusedElementBuildCache(IUIAutomationCacheRequest_ *, IUIAutomationElement_ **el) override { return GetFocusedElement(el); }
    HRESULT WINAPI CreateTreeWalker(IUIAutomationCondition_ *cond, IUIAutomationTreeWalker_ **w) override
    {
        if (!w || !tt_mem_writable(w, sizeof *w)) return E_POINTER;
        *w = nullptr;
        if (!cond) return E_POINTER;
        if (!tt_probe_com_slots(cond, {})) return E_INVALIDARG;
        IUIAutomationTreeWalker_ *res = new (std::nothrow) ComTreeWalker(cond, is_v8_);
        if (!res) return E_OUTOFMEMORY;
        if (!uia_poke(w, res)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_ControlViewWalker(IUIAutomationTreeWalker_ **w) override
    {
        IUIAutomationCondition_ *c = nullptr;
        get_ControlViewCondition(&c);
        HRESULT hr = CreateTreeWalker(c, w);
        if (c) c->Release();
        return hr;
    }
    HRESULT WINAPI get_ContentViewWalker(IUIAutomationTreeWalker_ **w) override
    {
        IUIAutomationCondition_ *c = nullptr;
        get_ContentViewCondition(&c);
        HRESULT hr = CreateTreeWalker(c, w);
        if (c) c->Release();
        return hr;
    }
    HRESULT WINAPI get_RawViewWalker(IUIAutomationTreeWalker_ **w) override
    {
        IUIAutomationCondition_ *c = nullptr;
        get_RawViewCondition(&c);
        HRESULT hr = CreateTreeWalker(c, w);
        if (c) c->Release();
        return hr;
    }
    HRESULT WINAPI get_RawViewCondition(IUIAutomationCondition_ **c) override { return CreateTrueCondition(c); }
    HRESULT WINAPI get_ControlViewCondition(IUIAutomationCondition_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_POINTER;
        *c = nullptr;
        VARIANT v = {}; v.vt = VT_BOOL; v.boolVal = VARIANT_FALSE;
        IUIAutomationCondition_ *prop = new (std::nothrow) ComPropCondition(PROP_IsControlElement, v, PCF_None);
        if (!prop) return E_OUTOFMEMORY;
        IUIAutomationCondition_ *nc = new (std::nothrow) ComNotCondition(prop);
        prop->Release();
        if (!nc) return E_OUTOFMEMORY;
        *c = nc;
        return S_OK;
    }
    HRESULT WINAPI get_ContentViewCondition(IUIAutomationCondition_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_POINTER;
        *c = nullptr;
        IUIAutomationCondition_ *ctrl = nullptr;
        HRESULT hr = get_ControlViewCondition(&ctrl);
        if (hr < 0 || !ctrl) return hr < 0 ? hr : E_OUTOFMEMORY;
        VARIANT v = {}; v.vt = VT_BOOL; v.boolVal = VARIANT_FALSE;
        IUIAutomationCondition_ *p2 = new (std::nothrow) ComPropCondition(PROP_IsContentElement, v, PCF_None);
        if (!p2) { ctrl->Release(); return E_OUTOFMEMORY; }
        IUIAutomationCondition_ *nc2 = new (std::nothrow) ComNotCondition(p2);
        p2->Release();
        if (!nc2) { ctrl->Release(); return E_OUTOFMEMORY; }
        IUIAutomationCondition_ *pair[2] = { ctrl, nc2 };
        tt::TryBuf tb;
        IUIAutomationCondition_ *ac = tb.append(pair, sizeof pair) ? new (std::nothrow) ComAndCondition(std::move(tb)) : nullptr;
        ctrl->Release();
        nc2->Release();
        if (!ac) return E_OUTOFMEMORY;
        *c = ac;
        return S_OK;
    }
    HRESULT WINAPI CreateCacheRequest(IUIAutomationCacheRequest_ **r) override
    {
        if (!r || !tt_mem_writable(r, sizeof *r)) return E_POINTER;
        *r = nullptr;
        IUIAutomationCondition_ *f = nullptr;
        HRESULT hr = get_ControlViewCondition(&f);
        if (hr < 0 || !f) return hr < 0 ? hr : E_OUTOFMEMORY;
        ComCacheRequest *c = new (std::nothrow) ComCacheRequest(f);
        if (!c) { f->Release(); return E_OUTOFMEMORY; }
        *r = c;
        return S_OK;
    }
    HRESULT WINAPI CreateTrueCondition(IUIAutomationCondition_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c) || !tt_poke_zero(c, sizeof *c)) return E_POINTER;
        IUIAutomationCondition_ *cond = new (std::nothrow) ComBoolCondition(TRUE);
        if (!cond) return E_OUTOFMEMORY;
        if (!uia_poke(c, cond)) { cond->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI CreateFalseCondition(IUIAutomationCondition_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c) || !tt_poke_zero(c, sizeof *c)) return E_POINTER;
        IUIAutomationCondition_ *cond = new (std::nothrow) ComBoolCondition(FALSE);
        if (!cond) return E_OUTOFMEMORY;
        if (!uia_poke(c, cond)) { cond->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI CreatePropertyCondition(int pid, VARIANT v, IUIAutomationCondition_ **c) override { return CreatePropertyConditionEx(pid, v, PCF_None, c); }
    HRESULT WINAPI CreatePropertyConditionEx(int pid, VARIANT v, int fl, IUIAutomationCondition_ **c) override
    {
        if (!c || !tt_mem_writable(c, sizeof *c)) return E_POINTER;
        *c = nullptr;
        if (pid < 30000 || pid > 30200) return E_INVALIDARG;
        if (pid == PROP_RuntimeId &&
            (v.vt != (VT_I4 | VT_ARRAY) || !sa_validate_1d(v.parray, sizeof(int32_t), VT_I4, false, nullptr, nullptr)))
            return E_INVALIDARG;
        IUIAutomationCondition_ *cond = new (std::nothrow) ComPropCondition(pid, v, fl);
        if (!cond) return E_OUTOFMEMORY;
        if (!uia_poke(c, cond)) { cond->Release(); return E_POINTER; }
        return S_OK;
    }
    template <class MultiCond>
    HRESULT create_cond_pair(IUIAutomationCondition_ *c1, IUIAutomationCondition_ *c2, IUIAutomationCondition_ **out)
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!c1 || !c2) return E_POINTER;
        if (!tt_probe_com_iface(c1, 3, true) || !tt_probe_com_iface(c2, 3, true)) return E_INVALIDARG;
        IUIAutomationCondition_ *q1 = nullptr, *q2 = nullptr;
        HRESULT hr1 = uia_qi_local(c1, IID_IUIAutomationCondition_, &q1);
        if (hr1 != S_OK || !tt_probe_com_iface(q1, 3, true)) return E_FAIL;
        tt::UnwindUndo q1_undo(q1, uia_unwind_release);
        HRESULT hr2 = uia_qi_local(c2, IID_IUIAutomationCondition_, &q2);
        if (hr2 != S_OK || !tt_probe_com_iface(q2, 3, true)) {
            q1_undo.end();
            tt::com_release_safe(q1);
            return E_FAIL;
        }
        tt::UnwindUndo q2_undo(q2, uia_unwind_release);
        IUIAutomationCondition_ *pair[2] = { q1, q2 };
        tt::TryBuf tb;
        auto *res = tb.append(pair, sizeof pair) ? new (std::nothrow) MultiCond(AdoptTag{}) : nullptr;
        if (!res) {
            tb = tt::TryBuf{};
            q2_undo.end();
            tt::com_release_safe(q2);
            q1_undo.end();
            tt::com_release_safe(q1);
            return E_OUTOFMEMORY;
        }
        res->adopt_children(std::move(tb));
        q2_undo.end();
        q1_undo.end();
        IUIAutomationCondition_ *out_c = res;
        if (!uia_poke(out, out_c)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI CreateAndCondition(IUIAutomationCondition_ *c1, IUIAutomationCondition_ *c2, IUIAutomationCondition_ **out) override
    {
        return create_cond_pair<ComAndCondition>(c1, c2, out);
    }
    struct CondArrayState {
        std::vector<IUnknown *> src;
        tt::TryBuf v;
        static void cleanup(void *p)
        {
            auto *s = static_cast<CondArrayState *>(p);
            if (!s) return;
            tt::UnwindUndo retry(s, cleanup);
            while (s->v.size() >= sizeof(IUIAutomationCondition_ *)) {
                size_t next_sz = s->v.size() - sizeof(IUIAutomationCondition_ *);
                IUIAutomationCondition_ *ci = nullptr;
                memcpy(&ci, s->v.data() + next_sz, sizeof ci);
                s->v.resize(next_sz);
                tt::com_release_safe(ci);
            }
            retry.end();
            delete s;
        }
    };
    template <class MultiCond>
    HRESULT create_cond_from_array(SAFEARRAY *sa, IUIAutomationCondition_ **out)
    {
        IUIAutomationCondition_ *z = nullptr;
        if (!out || !uia_poke(out, z)) return E_POINTER;
        size_t cnt = 0, bytes = 0;
        if (!sa_validate_1d(sa, sizeof(IUnknown *), VT_EMPTY, true, &cnt, &bytes))
            return E_INVALIDARG;
        auto *st = new (std::nothrow) CondArrayState();
        if (!st) return E_OUTOFMEMORY;
        tt::UnwindUndo guard(st, CondArrayState::cleanup);
        bool oom = false;
        if (cnt > 0) {
            IUnknown **data = nullptr;
            HRESULT ahr = sa_access(sa, (void **)&data);
            if (ahr < 0 || !data) {
                if (ahr >= 0) sa_unaccess(sa);
                guard.end();
                delete st;
                return E_INVALIDARG;
            }
            if (!tt::try_vec_grow(st->src, cnt)) {
                sa_unaccess(sa);
                guard.end();
                delete st;
                return E_OUTOFMEMORY;
            }
            st->src.resize(cnt);
            bool copied = tt_probe_peek_copy(st->src.data(), data, bytes);
            sa_unaccess(sa);
            if (!copied) {
                guard.end();
                delete st;
                return E_INVALIDARG;
            }
            for (size_t i = 0; i < cnt; ++i) {
                IUIAutomationCondition_ *ci = nullptr;
                HRESULT qhr = E_FAIL;
                if (tt_probe_com_iface(st->src[i], 3, true))
                    qhr = uia_qi_local(st->src[i], IID_IUIAutomationCondition_, &ci);
                if (qhr == S_OK && tt_probe_com_iface(ci, 3, true)) {
                    if (!st->v.append(&ci, sizeof ci)) {
                        tt::com_release_safe(ci);
                        oom = true;
                        break;
                    }
                }
            }
        }
        auto *res = oom ? nullptr : new (std::nothrow) MultiCond(AdoptTag{});
        if (!res) {
            guard.end();
            CondArrayState::cleanup(st);
            return E_OUTOFMEMORY;
        }
        res->adopt_children(std::move(st->v));
        guard.end();
        delete st;
        IUIAutomationCondition_ *out_c = res;
        if (!uia_poke(out, out_c)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI CreateAndConditionFromArray(SAFEARRAY *sa, IUIAutomationCondition_ **out) override
    {
        return create_cond_from_array<ComAndCondition>(sa, out);
    }
    HRESULT WINAPI CreateAndConditionFromNativeArray(IUIAutomationCondition_ **arr, int cnt, IUIAutomationCondition_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        size_t bytes = 0;
        if (cnt < 0 ||
            (cnt > 0 && (__builtin_mul_overflow((size_t)cnt, sizeof(void *), &bytes) || !arr || !tt_mem_readable(arr, bytes))))
            return E_INVALIDARG;
        tt::TryBuf tb;
        IUIAutomationCondition_ *chunk[32];
        size_t n = (size_t)cnt, off = 0;
        while (off < n) {
            size_t take = (n - off) < 32 ? (n - off) : 32;
            if (!tt_peek_copy(chunk, arr + off, take * sizeof(void *))) return E_INVALIDARG;
            if (!tb.append(chunk, take * sizeof(void *))) return E_OUTOFMEMORY;
            off += take;
        }
        auto *cp = reinterpret_cast<IUIAutomationCondition_ *const *>(tb.data());
        for (size_t i = 0; i < n; ++i) if (cp[i] && !tt_probe_com_iface(cp[i], 3, true)) return E_INVALIDARG;
        IUIAutomationCondition_ *res = new (std::nothrow) ComAndCondition(std::move(tb));
        if (!res) return E_OUTOFMEMORY;
        if (!uia_poke(out, res)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI CreateOrCondition(IUIAutomationCondition_ *c1, IUIAutomationCondition_ *c2, IUIAutomationCondition_ **out) override
    {
        return create_cond_pair<ComOrCondition>(c1, c2, out);
    }
    HRESULT WINAPI CreateOrConditionFromArray(SAFEARRAY *sa, IUIAutomationCondition_ **out) override
    {
        return create_cond_from_array<ComOrCondition>(sa, out);
    }
    HRESULT WINAPI CreateOrConditionFromNativeArray(IUIAutomationCondition_ **arr, int cnt, IUIAutomationCondition_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        size_t bytes = 0;
        if (cnt < 0 ||
            (cnt > 0 && (__builtin_mul_overflow((size_t)cnt, sizeof(void *), &bytes) || !arr || !tt_mem_readable(arr, bytes))))
            return E_INVALIDARG;
        tt::TryBuf tb;
        IUIAutomationCondition_ *chunk[32];
        size_t n = (size_t)cnt, off = 0;
        while (off < n) {
            size_t take = (n - off) < 32 ? (n - off) : 32;
            if (!tt_peek_copy(chunk, arr + off, take * sizeof(void *))) return E_INVALIDARG;
            if (!tb.append(chunk, take * sizeof(void *))) return E_OUTOFMEMORY;
            off += take;
        }
        auto *cp = reinterpret_cast<IUIAutomationCondition_ *const *>(tb.data());
        for (size_t i = 0; i < n; ++i) if (cp[i] && !tt_probe_com_iface(cp[i], 3, true)) return E_INVALIDARG;
        IUIAutomationCondition_ *res = new (std::nothrow) ComOrCondition(std::move(tb));
        if (!res) return E_OUTOFMEMORY;
        if (!uia_poke(out, res)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    static void drop_event_subs(std::vector<UiaEventSub *> *v)
    {
        for (size_t i = 0; i < v->size(); ++i) {
            UiaEventSub *s = (*v)[i];
            if (!s) continue;
            (*v)[i] = nullptr;
            s->release();
        }
    }
    static bool insert_event_locked(UiaEventSub *sub)
    {
        if (!tt::try_hash_insert_probe(g_events)) return false;
        sub->handle = g_next_event_handle++;
        g_events[sub->handle] = sub;
        __atomic_add_fetch(&g_event_listener_count, 1, __ATOMIC_ACQ_REL);
        return true;
    }
    template <class Pred>
    static bool take_matching_events_locked(std::vector<UiaEventSub *> *removed, Pred pred)
    {
        size_t cnt = 0;
        for (const auto &kv : g_events)
            if (pred(kv.second)) ++cnt;
        if (!cnt) return true;
        if (!tt::try_vec_grow(*removed, removed->size() + cnt)) return false;
        for (auto it = g_events.begin(); it != g_events.end(); ) {
            if (pred(it->second)) {
                removed->push_back(it->second);
                it = g_events.erase(it);
                __atomic_sub_fetch(&g_event_listener_count, 1, __ATOMIC_ACQ_REL);
            } else ++it;
        }
        return true;
    }
    struct HandlerGroupSnap {
        std::vector<ComEventHandlerGroup::EvItem> ev;
        std::vector<ComEventHandlerGroup::PropItem> pr;
        std::vector<ComEventHandlerGroup::StructItem> st;
        std::vector<ComEventHandlerGroup::TextEditItem> te;
        std::vector<ComEventHandlerGroup::ChangesItem> ch;
        std::vector<ComEventHandlerGroup::NotifItem> nf;
        std::vector<ComEventHandlerGroup::ActiveTextItem> at;
    };
    static bool copy_handler_group_snap_locked(ComEventHandlerGroup *g, HandlerGroupSnap *snap)
    {
        auto copy_plain = [](auto &dst, const auto &src) -> bool {
            if (src.empty()) return true;
            if (!tt::try_vec_grow(dst, src.size())) return false;
            dst.assign(src.begin(), src.end());
            return true;
        };
        if (!copy_plain(snap->ev, g->ev_items) ||
            !copy_plain(snap->st, g->struct_items) ||
            !copy_plain(snap->te, g->textedit_items) ||
            !copy_plain(snap->nf, g->notif_items) ||
            !copy_plain(snap->at, g->activetext_items))
            return false;
        if (!g->prop_items.empty()) {
            if (!tt::try_vec_grow(snap->pr, g->prop_items.size())) return false;
            for (const auto &x : g->prop_items) {
                ComEventHandlerGroup::PropItem cp{ x.scope, x.h, {} };
                if (!x.props.empty()) {
                    if (!tt::try_vec_grow(cp.props, x.props.size())) return false;
                    cp.props.assign(x.props.begin(), x.props.end());
                }
                snap->pr.push_back(std::move(cp));
            }
        }
        if (!g->changes_items.empty()) {
            if (!tt::try_vec_grow(snap->ch, g->changes_items.size())) return false;
            for (const auto &x : g->changes_items) {
                ComEventHandlerGroup::ChangesItem cp{ x.scope, {}, x.h };
                if (!x.types.empty()) {
                    if (!tt::try_vec_grow(cp.types, x.types.size())) return false;
                    cp.types.assign(x.types.begin(), x.types.end());
                }
                snap->ch.push_back(std::move(cp));
            }
        }
        return true;
    }
    HRESULT WINAPI CreateNotCondition(IUIAutomationCondition_ *c, IUIAutomationCondition_ **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!c) return E_POINTER;
        if (!tt_probe_com_iface(c, 3, true)) return E_INVALIDARG;
        IUIAutomationCondition_ *q = nullptr;
        HRESULT hr = uia_qi_local(c, IID_IUIAutomationCondition_, &q);
        if (hr != S_OK || !tt_probe_com_iface(q, 3, true)) return E_FAIL;
        tt::UnwindUndo q_u(q, uia_unwind_release);
        IUIAutomationCondition_ *res = new (std::nothrow) ComNotCondition(q);
        tt::UnwindUndo res_u(res, uia_unwind_release);
        q_u.end();
        { tt::AppCall app; q->Release(); }
        res_u.end();
        if (!res) return E_OUTOFMEMORY;
        if (!uia_poke(out, res)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI AddAutomationEventHandler(int eventId, IUIAutomationElement_ *el, int scope, IUIAutomationCacheRequest_ *, IUIAutomationEventHandler_ *handler) override
    {
        if (!el || !handler) return E_POINTER;
        if (!tt_probe_com_iface(el, 3, true) || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        if (eventId == EVT_AutomationFocusChanged) return E_INVALIDARG;
        UiaEventSub *sub = new (std::nothrow) UiaEventSub();
        if (!sub) return E_OUTOFMEMORY;
        tt::UnwindUndo sub_undo(sub, [](void *p) { static_cast<UiaEventSub *>(p)->release(); });
        sub->event_id = eventId;
        sub->scope = scope;
        sub->is_v8_sub = is_v8_;
        { tt::AppCall app; handler->AddRef(); }
        sub->com_ev_handler = handler;
        if (!capture_com_element_root(el, sub)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool inserted = insert_event_locked(sub);
        pthread_mutex_unlock(&g_uia_lock);
        if (!inserted) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        sub_undo.end();
        uia_com_event_hook_inc();
        return S_OK;
    }
    HRESULT WINAPI RemoveAutomationEventHandler(int eventId, IUIAutomationElement_ *el, IUIAutomationEventHandler_ *handler) override
    {
        if (!handler) return S_OK;
        HWND el_hwnd = nullptr;
        IRawElementProviderSimple_ *el_prov = nullptr;
        if (el) {
            if (UiaNode *n = acquire_node_from_com_element(el)) {
                bool disc = false;
                snapshot_node_provider(n, &el_prov, &el_hwnd, &disc);
                n->Release();
            }
        }
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            bool match_h = (s->com_ev_handler == handler) ||
                           (eventId == EVT_AutomationFocusChanged &&
                            (void *)s->com_focus_handler == (void *)handler);
            return s->event_id == eventId && match_h && sub_matches_element(s, el_hwnd, el_prov);
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        uia_com_event_hook_dec((int)removed->size());
        if (el_prov) tt::com_release_safe(el_prov);
        drop_event_subs(removed.p);
        return S_OK;
    }
    HRESULT WINAPI AddPropertyChangedEventHandlerNativeArray(IUIAutomationElement_ *el, int scope, IUIAutomationCacheRequest_ *, IUIAutomationPropertyChangedEventHandler_ *handler, int *props, int cnt) override
    {
        size_t bytes = 0;
        if (!el || !handler) return E_POINTER;
        if (!tt_probe_com_iface(el, 3, true) || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        if (cnt < 0 ||
            (cnt > 0 && (__builtin_mul_overflow((size_t)cnt, sizeof(int), &bytes) || !props || !tt_mem_readable(props, bytes))))
            return E_INVALIDARG;
        if (cnt > 0 && !tt::try_alloc_probe(bytes)) return E_OUTOFMEMORY;
        UiaEventSub *sub = new (std::nothrow) UiaEventSub();
        if (!sub) return E_OUTOFMEMORY;
        tt::UnwindUndo sub_undo(sub, [](void *p) { static_cast<UiaEventSub *>(p)->release(); });
        sub->event_id = EVT_AutomationPropertyChanged;
        sub->scope = scope;
        sub->is_v8_sub = is_v8_;
        if (cnt > 0) {
            if (!tt::try_vec_grow(sub->prop_ids, (size_t)cnt)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
            sub->prop_ids.resize((size_t)cnt);
            if (!tt_peek_copy(sub->prop_ids.data(), props, bytes)) { sub_undo.end(); sub->release(); return E_INVALIDARG; }
        }
        { tt::AppCall app; handler->AddRef(); }
        sub->com_prop_handler = handler;
        if (!capture_com_element_root(el, sub)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool inserted = insert_event_locked(sub);
        pthread_mutex_unlock(&g_uia_lock);
        if (!inserted) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        sub_undo.end();
        uia_com_event_hook_inc();
        return S_OK;
    }
    HRESULT WINAPI AddPropertyChangedEventHandler(IUIAutomationElement_ *el, int scope, IUIAutomationCacheRequest_ *cr, IUIAutomationPropertyChangedEventHandler_ *handler, SAFEARRAY *propArr) override
    {
        if (!propArr)
            return AddPropertyChangedEventHandlerNativeArray(el, scope, cr, handler, nullptr, 0);
        tt::BoxVec<int> props;
        if (!props.v) return E_OUTOFMEMORY;
        size_t cnt = 0, bytes = 0;
        if (!sa_validate_1d(propArr, sizeof(int), VT_I4, false, &cnt, &bytes) || cnt > (size_t)INT_MAX)
            return E_INVALIDARG;
        if (cnt > 0) {
            if (!tt::try_vec_grow(*props.v, cnt)) return E_OUTOFMEMORY;
            int *d = nullptr;
            if (sa_access(propArr, (void **)&d) < 0 || !d || !tt_mem_readable(d, bytes)) {
                if (d) sa_unaccess(propArr);
                return E_INVALIDARG;
            }
            props.v->resize(cnt);
            bool ok = tt_peek_copy(props.v->data(), d, bytes);
            sa_unaccess(propArr);
            if (!ok) return E_INVALIDARG;
        }
        return AddPropertyChangedEventHandlerNativeArray(el, scope, cr, handler, props.v->empty() ? nullptr : props.v->data(), (int)props.v->size());
    }
    HRESULT WINAPI RemovePropertyChangedEventHandler(IUIAutomationElement_ *el, IUIAutomationPropertyChangedEventHandler_ *handler) override
    {
        if (!handler) return S_OK;
        HWND el_hwnd = nullptr;
        IRawElementProviderSimple_ *el_prov = nullptr;
        if (el) {
            if (UiaNode *n = acquire_node_from_com_element(el)) {
                bool disc = false;
                snapshot_node_provider(n, &el_prov, &el_hwnd, &disc);
                n->Release();
            }
        }
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            return s->com_prop_handler == handler && sub_matches_element(s, el_hwnd, el_prov);
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        uia_com_event_hook_dec((int)removed->size());
        if (el_prov) tt::com_release_safe(el_prov);
        drop_event_subs(removed.p);
        return S_OK;
    }
    HRESULT WINAPI AddStructureChangedEventHandler(IUIAutomationElement_ *el, int scope, IUIAutomationCacheRequest_ *, IUIAutomationStructureChangedEventHandler_ *handler) override
    {
        if (!el || !handler) return E_POINTER;
        if (!tt_probe_com_iface(el, 3, true) || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        UiaEventSub *sub = new (std::nothrow) UiaEventSub();
        if (!sub) return E_OUTOFMEMORY;
        tt::UnwindUndo sub_undo(sub, [](void *p) { static_cast<UiaEventSub *>(p)->release(); });
        sub->event_id = EVT_StructureChanged;
        sub->scope = scope;
        sub->is_v8_sub = is_v8_;
        { tt::AppCall app; handler->AddRef(); }
        sub->com_struct_handler = handler;
        if (!capture_com_element_root(el, sub)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool inserted = insert_event_locked(sub);
        pthread_mutex_unlock(&g_uia_lock);
        if (!inserted) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        sub_undo.end();
        uia_com_event_hook_inc();
        return S_OK;
    }
    HRESULT WINAPI RemoveStructureChangedEventHandler(IUIAutomationElement_ *el, IUIAutomationStructureChangedEventHandler_ *handler) override
    {
        if (!handler) return S_OK;
        HWND el_hwnd = nullptr;
        IRawElementProviderSimple_ *el_prov = nullptr;
        if (el) {
            if (UiaNode *n = acquire_node_from_com_element(el)) {
                bool disc = false;
                snapshot_node_provider(n, &el_prov, &el_hwnd, &disc);
                n->Release();
            }
        }
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            return s->com_struct_handler == handler && sub_matches_element(s, el_hwnd, el_prov);
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        uia_com_event_hook_dec((int)removed->size());
        if (el_prov) tt::com_release_safe(el_prov);
        drop_event_subs(removed.p);
        return S_OK;
    }
    HRESULT WINAPI AddFocusChangedEventHandler(IUIAutomationCacheRequest_ *, IUIAutomationFocusChangedEventHandler_ *handler) override
    {
        if (!handler) return E_POINTER;
        if (!tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        UiaEventSub *sub = new (std::nothrow) UiaEventSub();
        if (!sub) return E_OUTOFMEMORY;
        tt::UnwindUndo sub_undo(sub, [](void *p) { static_cast<UiaEventSub *>(p)->release(); });
        sub->event_id = EVT_AutomationFocusChanged;
        sub->scope = Scope_Subtree;
        sub->is_v8_sub = is_v8_;
        { tt::AppCall app; handler->AddRef(); }
        sub->com_focus_handler = handler;
        if (HWND fh = get_focus_hwnd()) {
            if (!tt::try_hash_insert_probe(sub->advised_focus_hwnds)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
            sub->advised_focus_hwnds.insert(fh);
        }
        pthread_mutex_lock(&g_uia_lock);
        bool inserted = insert_event_locked(sub);
        pthread_mutex_unlock(&g_uia_lock);
        if (!inserted) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        sub_undo.end();
        uia_com_event_hook_inc();
        advise_hwnd_providers_added(get_desktop_hwnd(), EVT_AutomationFocusChanged, {});
        return S_OK;
    }
    HRESULT WINAPI RemoveFocusChangedEventHandler(IUIAutomationFocusChangedEventHandler_ *handler) override
    {
        if (!handler) return S_OK;
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) return E_OUTOFMEMORY;
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            return s->com_focus_handler == handler;
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) return E_OUTOFMEMORY;
        uia_com_event_hook_dec((int)removed->size());
        drop_event_subs(removed.p);
        return S_OK;
    }
    HRESULT WINAPI RemoveAllEventHandlers() override
    {
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) return E_OUTOFMEMORY;
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            return s->has_com_handler();
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) return E_OUTOFMEMORY;
        uia_com_event_hook_dec((int)removed->size());
        drop_event_subs(removed.p);
        return S_OK;
    }
    HRESULT WINAPI IntNativeArrayToSafeArray(int *arr, int cnt, SAFEARRAY **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        size_t bytes = 0;
        if (cnt < 0 ||
            (cnt > 0 && (__builtin_mul_overflow((size_t)cnt, sizeof(int), &bytes) || !arr || !tt_mem_readable(arr, bytes))))
            return E_INVALIDARG;
        SAFEARRAY *sa = make_int_safearray(arr, (size_t)cnt);
        if (!sa) return E_OUTOFMEMORY;
        if (!uia_poke(out, sa)) { sa_destroy(sa); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI IntSafeArrayToNativeArray(SAFEARRAY *sa, int **arr, int *cnt) override
    {
        if (!arr || !cnt || !tt_mem_writable(arr, sizeof *arr) || !tt_mem_writable(cnt, sizeof *cnt)) return E_POINTER;
        *arr = nullptr;
        *cnt = 0;
        if (!sa) return S_OK;
        size_t n = 0, bytes = 0;
        if (!sa_validate_1d(sa, sizeof(int), VT_I4, false, &n, &bytes) || n > (size_t)INT_MAX)
            return E_INVALIDARG;
        if (n == 0) return S_OK;
        int *data = nullptr;
        if (sa_access(sa, (void **)&data) < 0 || !data || !tt_mem_readable(data, bytes)) {
            if (data) sa_unaccess(sa);
            return E_INVALIDARG;
        }
        int *buf = (int *)tt_CoTaskMemAlloc(bytes);
        if (!buf) { sa_unaccess(sa); return E_OUTOFMEMORY; }
        memcpy(buf, data, bytes);
        sa_unaccess(sa);
        int n_int = (int)n;
        if (!tt_poke_copy(cnt, &n_int, sizeof(n_int)) || !tt_poke_copy(arr, &buf, sizeof(buf))) {
            int zero = 0;
            tt_poke_copy(cnt, &zero, sizeof(zero));
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI RectToVariant(RECT rc, VARIANT *v) override
    {
        if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER;
        tt_VariantInit(v);
        SAFEARRAY *sa = make_rect_safearray(rc);
        if (!sa) return E_OUTOFMEMORY;
        v->vt = (VARTYPE)(VT_ARRAY | VT_R8);
        v->parray = sa;
        return S_OK;
    }
    HRESULT WINAPI VariantToRect(VARIANT v, RECT *rc) override
    {
        if (!rc || !tt_mem_writable(rc, sizeof *rc)) return E_POINTER;
        if (v.vt != (VT_ARRAY | VT_R8) || !v.parray) return E_INVALIDARG;
        size_t n = 0, bytes = 0;
        if (!sa_validate_1d(v.parray, sizeof(double), VT_R8, false, &n, &bytes) || n != 4)
            return E_INVALIDARG;
        double *d = nullptr;
        if (sa_access(v.parray, (void **)&d) < 0 || !d || !tt_mem_readable(d, bytes)) {
            if (d) sa_unaccess(v.parray);
            return E_INVALIDARG;
        }
        RECT out = { clamp_coord_long(d[0]), clamp_coord_long(d[1]), clamp_coord_long(d[0] + d[2]), clamp_coord_long(d[1] + d[3]) };
        sa_unaccess(v.parray);
        memcpy(rc, &out, sizeof out);
        return S_OK;
    }
    HRESULT WINAPI SafeArrayToRectNativeArray(SAFEARRAY *sa, RECT **arr, int *cnt) override
    {
        if (!arr || !cnt || !tt_mem_writable(arr, sizeof *arr) || !tt_mem_writable(cnt, sizeof *cnt)) return E_POINTER;
        *arr = nullptr;
        *cnt = 0;
        if (!sa) return S_OK;
        size_t n = 0, bytes = 0;
        if (!sa_validate_1d(sa, sizeof(double), VT_R8, false, &n, &bytes))
            return E_INVALIDARG;
        if (n == 0) return S_OK;
        if ((n % 4) != 0) return E_INVALIDARG;
        size_t rcnt = n / 4;
        if (rcnt > (size_t)INT_MAX) return E_INVALIDARG;
        size_t out_bytes = 0;
        if (__builtin_mul_overflow(rcnt, sizeof(RECT), &out_bytes)) return E_INVALIDARG;
        double *d = nullptr;
        if (sa_access(sa, (void **)&d) < 0 || !d || !tt_mem_readable(d, bytes)) {
            if (d) sa_unaccess(sa);
            return E_INVALIDARG;
        }
        RECT *buf = (RECT *)tt_CoTaskMemAlloc(out_bytes);
        if (!buf) { sa_unaccess(sa); return E_OUTOFMEMORY; }
        for (size_t i = 0; i < rcnt; ++i) {
            buf[i].left = clamp_coord_long(d[i * 4]);
            buf[i].top = clamp_coord_long(d[i * 4 + 1]);
            buf[i].right = clamp_coord_long(d[i * 4] + d[i * 4 + 2]);
            buf[i].bottom = clamp_coord_long(d[i * 4 + 1] + d[i * 4 + 3]);
        }
        sa_unaccess(sa);
        int out_cnt = (int)rcnt;
        if (!tt_poke_copy(cnt, &out_cnt, sizeof(out_cnt)) ||
            !tt_poke_copy(arr, &buf, sizeof(buf))) {
            tt_CoTaskMemFree(buf);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI CreateProxyFactoryEntry(IUnknown *factory, IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (!factory) return E_POINTER;
        if (!tt_probe_com_iface(factory, 3, true)) return E_INVALIDARG;
        IUIAutomationProxyFactory_ *pf = nullptr;
        HRESULT qhr = uia_qi_local(factory, IID_IUIAutomationProxyFactory_, &pf);
        if (qhr != S_OK || !tt_probe_com_iface(pf, 3, true))
            return E_INVALIDARG;
        tt::UnwindUndo pf_u(pf, uia_unwind_release);
        auto *e = new (std::nothrow) ComProxyFactoryEntry(pf);
        tt::UnwindUndo e_u(static_cast<IUnknown *>(e), uia_unwind_release);
        pf_u.end();
        { tt::AppCall app; pf->Release(); }
        e_u.end();
        if (!e) return E_OUTOFMEMORY;
        IUnknown *res = static_cast<IUnknown *>(e);
        if (!uia_poke(out, res)) { e->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI get_ProxyFactoryMapping(IUnknown **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        pthread_mutex_lock(&map_mu_);
        if (!proxy_map_) proxy_map_ = new (std::nothrow) ComProxyFactoryMapping();
        ComProxyFactoryMapping *m = proxy_map_;
        pthread_mutex_unlock(&map_mu_);
        if (!m) return E_OUTOFMEMORY;
        /* proxy_map_ stays alive for the lifetime of this CUIAutomationImpl */
        m->AddRef();
        *out = static_cast<IUnknown *>(m);
        return S_OK;
    }
    HRESULT WINAPI GetPropertyProgrammaticName(int prop, BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof *name)) return E_POINTER;
        const char16_t *s = nullptr;
        switch (prop) {
        case PROP_RuntimeId: s = u"RuntimeId"; break;
        case PROP_BoundingRectangle: s = u"BoundingRectangle"; break;
        case PROP_ProcessId: s = u"ProcessId"; break;
        case PROP_ControlType: s = u"ControlType"; break;
        case PROP_Name: s = u"Name"; break;
        case PROP_ClassName: s = u"ClassName"; break;
        case PROP_AutomationId: s = u"AutomationId"; break;
        case PROP_IsEnabled: s = u"IsEnabled"; break;
        case PROP_NativeWindowHandle: s = u"NativeWindowHandle"; break;
        case PROP_FrameworkId: s = u"FrameworkId"; break;
        default: *name = nullptr; return E_INVALIDARG;
        }
        BSTR b = bstr_lit(s);
        if (!b) return E_OUTOFMEMORY;
        if (!uia_poke(name, b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetPatternProgrammaticName(int pat, BSTR *name) override
    {
        if (!name || !tt_mem_writable(name, sizeof *name)) return E_POINTER;
        const char16_t *s = nullptr;
        switch (pat) {
        case 10000: s = u"InvokePattern"; break;
        case 10001: s = u"SelectionPattern"; break;
        case 10002: s = u"ValuePattern"; break;
        case 10003: s = u"RangeValuePattern"; break;
        case 10004: s = u"ScrollPattern"; break;
        case 10005: s = u"ExpandCollapsePattern"; break;
        case 10006: s = u"GridPattern"; break;
        case 10007: s = u"GridItemPattern"; break;
        case 10008: s = u"MultipleViewPattern"; break;
        case 10009: s = u"WindowPattern"; break;
        case 10010: s = u"SelectionItemPattern"; break;
        case 10011: s = u"DockPattern"; break;
        case 10012: s = u"TablePattern"; break;
        case 10013: s = u"TableItemPattern"; break;
        case 10014: s = u"TextPattern"; break;
        case 10015: s = u"TogglePattern"; break;
        case 10016: s = u"TransformPattern"; break;
        case 10017: s = u"ScrollItemPattern"; break;
        case 10018: s = u"LegacyIAccessiblePattern"; break;
        case 10019: s = u"ItemContainerPattern"; break;
        case 10020: s = u"VirtualizedItemPattern"; break;
        case 10021: s = u"SynchronizedInputPattern"; break;
        case 10022: s = u"ObjectModelPattern"; break;
        case 10023: s = u"AnnotationPattern"; break;
        case 10024: s = u"TextPattern2"; break;
        case 10025: s = u"StylesPattern"; break;
        case 10026: s = u"SpreadsheetPattern"; break;
        case 10027: s = u"SpreadsheetItemPattern"; break;
        case 10028: s = u"TransformPattern2"; break;
        case 10029: s = u"TextChildPattern"; break;
        case 10030: s = u"DragPattern"; break;
        case 10031: s = u"DropTargetPattern"; break;
        case 10032: s = u"TextEditPattern"; break;
        case 10033: s = u"CustomNavigationPattern"; break;
        default: *name = nullptr; return E_INVALIDARG;
        }
        BSTR b = bstr_lit(s);
        if (!b) return E_OUTOFMEMORY;
        if (!uia_poke(name, b)) { tt_SysFreeString(b); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI PollForPotentialSupportedPatterns(IUIAutomationElement_ *, SAFEARRAY **ids, SAFEARRAY **names) override
    {
        if (!ids || !names || !tt_mem_writable(ids, sizeof *ids) || !tt_mem_writable(names, sizeof *names)) return E_POINTER;
        *ids = nullptr;
        *names = nullptr;
        SAFEARRAY *s_ids = sa_create_vec(VT_I4, 0, 0);
        SAFEARRAY *s_names = sa_create_vec(VT_BSTR, 0, 0);
        if (!s_ids || !s_names) {
            if (s_ids) sa_destroy(s_ids);
            if (s_names) sa_destroy(s_names);
            return E_OUTOFMEMORY;
        }
        *ids = s_ids;
        *names = s_names;
        return S_OK;
    }
    HRESULT WINAPI PollForPotentialSupportedProperties(IUIAutomationElement_ *, SAFEARRAY **ids, SAFEARRAY **names) override
    {
        if (!ids || !names || !tt_mem_writable(ids, sizeof *ids) || !tt_mem_writable(names, sizeof *names)) return E_POINTER;
        *ids = nullptr;
        *names = nullptr;
        SAFEARRAY *s_ids = sa_create_vec(VT_I4, 0, 0);
        SAFEARRAY *s_names = sa_create_vec(VT_BSTR, 0, 0);
        if (!s_ids || !s_names) {
            if (s_ids) sa_destroy(s_ids);
            if (s_names) sa_destroy(s_names);
            return E_OUTOFMEMORY;
        }
        *ids = s_ids;
        *names = s_names;
        return S_OK;
    }
    HRESULT WINAPI CheckNotSupported(VARIANT v, BOOL *isNotSup) override
    {
        if (!isNotSup || !tt_mem_writable(isNotSup, sizeof *isNotSup)) return E_POINTER;
        *isNotSup = (v.vt == VT_UNKNOWN && v.punkVal == static_cast<tt::IUnknown *>(&g_uia_not_supported)) ? TRUE : FALSE;
        return S_OK;
    }
    HRESULT WINAPI get_ReservedNotSupportedValue(IUnknown **out) override { return tt_UiaGetReservedNotSupportedValue((void **)out); }
    HRESULT WINAPI get_ReservedMixedAttributeValue(IUnknown **out) override { return tt_UiaGetReservedMixedAttributeValue((void **)out); }
    HRESULT WINAPI ElementFromIAccessible(IAccessible_uia_ *acc, int childId, IUIAutomationElement_ **el) override
    {
        if (!el || !tt_mem_writable(el, sizeof *el)) return E_POINTER;
        *el = nullptr;
        IRawElementProviderSimple_ *prov = nullptr;
        HRESULT hr = tt_UiaProviderFromIAccessible(acc, childId, UIA_PFIA_DEFAULT_, &prov);
        if (hr < 0 || !prov) return hr < 0 ? hr : E_FAIL;
        void *hn = nullptr;
        hr = tt_UiaNodeFromProvider(prov, &hn);
        prov->Release();
        if (hr < 0 || !hn) return hr < 0 ? hr : E_FAIL;
        IUIAutomationElement_ *res = make_com_element_from_node(hn, is_v8_);
        tt_UiaNodeRelease(hn);
        if (!res) return E_OUTOFMEMORY;
        if (!uia_poke(el, res)) { res->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI ElementFromIAccessibleBuildCache(IAccessible_uia_ *acc, int childId, IUIAutomationCacheRequest_ *, IUIAutomationElement_ **el) override
    {
        return ElementFromIAccessible(acc, childId, el);
    }
    /* IUIAutomation2 methods */
    HRESULT WINAPI get_AutoSetFocus(BOOL *autoSetFocus) override
    {
        if (!autoSetFocus || !tt_mem_writable(autoSetFocus, sizeof *autoSetFocus)) return E_POINTER;
        *autoSetFocus = __atomic_load_n(&auto_set_focus_, __ATOMIC_ACQUIRE);
        return S_OK;
    }
    HRESULT WINAPI put_AutoSetFocus(BOOL autoSetFocus) override
    {
        __atomic_store_n(&auto_set_focus_, autoSetFocus ? TRUE : FALSE, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI get_ConnectionTimeout(DWORD *timeout) override
    {
        if (!timeout || !tt_mem_writable(timeout, sizeof *timeout)) return E_POINTER;
        *timeout = __atomic_load_n(&conn_timeout_, __ATOMIC_ACQUIRE);
        return S_OK;
    }
    HRESULT WINAPI put_ConnectionTimeout(DWORD timeout) override
    {
        __atomic_store_n(&conn_timeout_, timeout, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI get_TransactionTimeout(DWORD *timeout) override
    {
        if (!timeout || !tt_mem_writable(timeout, sizeof *timeout)) return E_POINTER;
        *timeout = __atomic_load_n(&tx_timeout_, __ATOMIC_ACQUIRE);
        return S_OK;
    }
    HRESULT WINAPI put_TransactionTimeout(DWORD timeout) override
    {
        __atomic_store_n(&tx_timeout_, timeout, __ATOMIC_RELEASE);
        return S_OK;
    }
    /* IUIAutomation3 methods */
    HRESULT WINAPI AddTextEditTextChangedEventHandler(IUIAutomationElement_ *el, int scope, int changeType,
                                                      IUIAutomationCacheRequest_ *,
                                                      IUIAutomationTextEditTextChangedEventHandler_ *handler) override
    {
        if (!el || !handler) return E_POINTER;
        if (!tt_probe_com_iface(el, 3, true) || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        UiaEventSub *sub = new (std::nothrow) UiaEventSub();
        if (!sub) return E_OUTOFMEMORY;
        tt::UnwindUndo sub_undo(sub, [](void *p) { static_cast<UiaEventSub *>(p)->release(); });
        sub->event_id = EVT_TextEdit_TextChanged;
        sub->scope = scope;
        sub->textedit_change_type = changeType;
        sub->is_v8_sub = is_v8_;
        { tt::AppCall app; handler->AddRef(); }
        sub->com_textedit_handler = handler;
        if (!capture_com_element_root(el, sub)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool inserted = insert_event_locked(sub);
        pthread_mutex_unlock(&g_uia_lock);
        if (!inserted) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        sub_undo.end();
        uia_com_event_hook_inc();
        return S_OK;
    }
    HRESULT WINAPI RemoveTextEditTextChangedEventHandler(IUIAutomationElement_ *el,
                                                         IUIAutomationTextEditTextChangedEventHandler_ *handler) override
    {
        if (!handler) return S_OK;
        HWND el_hwnd = nullptr;
        IRawElementProviderSimple_ *el_prov = nullptr;
        if (el) {
            if (UiaNode *n = acquire_node_from_com_element(el)) {
                bool disc = false;
                snapshot_node_provider(n, &el_prov, &el_hwnd, &disc);
                n->Release();
            }
        }
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            return s->com_textedit_handler == handler && sub_matches_element(s, el_hwnd, el_prov);
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        uia_com_event_hook_dec((int)removed->size());
        if (el_prov) tt::com_release_safe(el_prov);
        drop_event_subs(removed.p);
        return S_OK;
    }
    /* IUIAutomation4 methods */
    HRESULT WINAPI AddChangesEventHandler(IUIAutomationElement_ *el, int scope, int *changeTypes, int changesCount,
                                          IUIAutomationCacheRequest_ *,
                                          IUIAutomationChangesEventHandler_ *handler) override
    {
        if (!el || !handler) return E_POINTER;
        if (!tt_probe_com_iface(el, 3, true) || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        size_t bytes = 0;
        if (changesCount < 0 ||
            (changesCount > 0 && (__builtin_mul_overflow((size_t)changesCount, sizeof(int), &bytes) || !changeTypes || !tt_mem_readable(changeTypes, bytes))))
            return E_INVALIDARG;
        if (changesCount > 0 && !tt::try_alloc_probe(bytes)) return E_OUTOFMEMORY;
        UiaEventSub *sub = new (std::nothrow) UiaEventSub();
        if (!sub) return E_OUTOFMEMORY;
        tt::UnwindUndo sub_undo(sub, [](void *p) { static_cast<UiaEventSub *>(p)->release(); });
        sub->event_id = EVT_Changes;
        sub->scope = scope;
        sub->is_v8_sub = is_v8_;
        if (changesCount > 0) {
            if (!tt::try_vec_grow(sub->change_types, (size_t)changesCount)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
            sub->change_types.resize((size_t)changesCount);
            if (!tt_peek_copy(sub->change_types.data(), changeTypes, bytes)) { sub_undo.end(); sub->release(); return E_INVALIDARG; }
        }
        { tt::AppCall app; handler->AddRef(); }
        sub->com_changes_handler = handler;
        if (!capture_com_element_root(el, sub)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool inserted = insert_event_locked(sub);
        pthread_mutex_unlock(&g_uia_lock);
        if (!inserted) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        sub_undo.end();
        uia_com_event_hook_inc();
        return S_OK;
    }
    HRESULT WINAPI RemoveChangesEventHandler(IUIAutomationElement_ *el,
                                             IUIAutomationChangesEventHandler_ *handler) override
    {
        if (!handler) return S_OK;
        HWND el_hwnd = nullptr;
        IRawElementProviderSimple_ *el_prov = nullptr;
        if (el) {
            if (UiaNode *n = acquire_node_from_com_element(el)) {
                bool disc = false;
                snapshot_node_provider(n, &el_prov, &el_hwnd, &disc);
                n->Release();
            }
        }
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            return s->com_changes_handler == handler && sub_matches_element(s, el_hwnd, el_prov);
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        uia_com_event_hook_dec((int)removed->size());
        if (el_prov) tt::com_release_safe(el_prov);
        drop_event_subs(removed.p);
        return S_OK;
    }
    /* IUIAutomation5 methods */
    HRESULT WINAPI AddNotificationEventHandler(IUIAutomationElement_ *el, int scope,
                                               IUIAutomationCacheRequest_ *,
                                               IUIAutomationNotificationEventHandler_ *handler) override
    {
        if (!el || !handler) return E_POINTER;
        if (!tt_probe_com_iface(el, 3, true) || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        UiaEventSub *sub = new (std::nothrow) UiaEventSub();
        if (!sub) return E_OUTOFMEMORY;
        tt::UnwindUndo sub_undo(sub, [](void *p) { static_cast<UiaEventSub *>(p)->release(); });
        sub->event_id = EVT_Notification;
        sub->scope = scope;
        sub->is_v8_sub = is_v8_;
        { tt::AppCall app; handler->AddRef(); }
        sub->com_notif_handler = handler;
        if (!capture_com_element_root(el, sub)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool inserted = insert_event_locked(sub);
        pthread_mutex_unlock(&g_uia_lock);
        if (!inserted) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        sub_undo.end();
        uia_com_event_hook_inc();
        return S_OK;
    }
    HRESULT WINAPI RemoveNotificationEventHandler(IUIAutomationElement_ *el,
                                                  IUIAutomationNotificationEventHandler_ *handler) override
    {
        if (!handler) return S_OK;
        HWND el_hwnd = nullptr;
        IRawElementProviderSimple_ *el_prov = nullptr;
        if (el) {
            if (UiaNode *n = acquire_node_from_com_element(el)) {
                bool disc = false;
                snapshot_node_provider(n, &el_prov, &el_hwnd, &disc);
                n->Release();
            }
        }
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            return s->com_notif_handler == handler && sub_matches_element(s, el_hwnd, el_prov);
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        uia_com_event_hook_dec((int)removed->size());
        if (el_prov) tt::com_release_safe(el_prov);
        drop_event_subs(removed.p);
        return S_OK;
    }
    /* IUIAutomation6 methods */
    HRESULT WINAPI CreateEventHandlerGroup(IUIAutomationEventHandlerGroup_ **group) override
    {
        if (!group || !tt_poke(group, (IUIAutomationEventHandlerGroup_ *)nullptr)) return E_POINTER;
        auto *obj = ComEventHandlerGroup::create();
        if (!obj) return E_OUTOFMEMORY;
        if (!tt_poke(group, static_cast<IUIAutomationEventHandlerGroup_ *>(obj))) {
            obj->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI AddEventHandlerGroup(IUIAutomationElement_ *el, IUIAutomationEventHandlerGroup_ *group) override
    {
        if (!el || !group) return E_POINTER;
        UiaSelfPin<CUIAutomationImpl> self_pin(this);
        ComEventHandlerGroup *g = ComEventHandlerGroup::acquire_group(group);
        if (!g) return E_INVALIDARG;
        tt::UnwindUndo g_u(static_cast<IUnknown *>(g), uia_unwind_release);
        tt::Box<HandlerGroupSnap> snap;
        if (!snap) { g_u.end(); g->Release(); return E_OUTOFMEMORY; }
        /* Group entries are append-only until ~ComEventHandlerGroup, so holding `g` keeps every handler alive. */
        pthread_mutex_lock(&g->mu);
        bool snap_ok = copy_handler_group_snap_locked(g, snap.p);
        pthread_mutex_unlock(&g->mu);
        if (!snap_ok) { g_u.end(); g->Release(); return E_OUTOFMEMORY; }
        HRESULT hr = S_OK;
        for (auto &x : snap->ev) if (hr == S_OK) hr = AddAutomationEventHandler(x.eventId, el, x.scope, nullptr, x.h);
        for (auto &x : snap->pr) if (hr == S_OK) hr = AddPropertyChangedEventHandlerNativeArray(el, x.scope, nullptr, x.h, x.props.empty() ? nullptr : x.props.data(), (int)x.props.size());
        for (auto &x : snap->st) if (hr == S_OK) hr = AddStructureChangedEventHandler(el, x.scope, nullptr, x.h);
        for (auto &x : snap->te) if (hr == S_OK) hr = AddTextEditTextChangedEventHandler(el, x.scope, x.changeType, nullptr, x.h);
        for (auto &x : snap->ch) if (hr == S_OK) hr = AddChangesEventHandler(el, x.scope, x.types.empty() ? nullptr : x.types.data(), (int)x.types.size(), nullptr, x.h);
        for (auto &x : snap->nf) if (hr == S_OK) hr = AddNotificationEventHandler(el, x.scope, nullptr, x.h);
        for (auto &x : snap->at) if (hr == S_OK) hr = AddActiveTextPositionChangedEventHandler(el, x.scope, nullptr, x.h);
        g_u.end();
        g->Release();
        return hr;
    }
    HRESULT WINAPI RemoveEventHandlerGroup(IUIAutomationElement_ *el, IUIAutomationEventHandlerGroup_ *group) override
    {
        if (!el || !group) return E_POINTER;
        UiaSelfPin<CUIAutomationImpl> self_pin(this);
        ComEventHandlerGroup *g = ComEventHandlerGroup::acquire_group(group);
        if (!g) return E_INVALIDARG;
        tt::UnwindUndo g_u(static_cast<IUnknown *>(g), uia_unwind_release);
        tt::Box<HandlerGroupSnap> snap;
        if (!snap) { g_u.end(); g->Release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g->mu);
        bool snap_ok = copy_handler_group_snap_locked(g, snap.p);
        pthread_mutex_unlock(&g->mu);
        if (!snap_ok) { g_u.end(); g->Release(); return E_OUTOFMEMORY; }
        for (auto &x : snap->ev) RemoveAutomationEventHandler(x.eventId, el, x.h);
        for (auto &x : snap->pr) RemovePropertyChangedEventHandler(el, x.h);
        for (auto &x : snap->st) RemoveStructureChangedEventHandler(el, x.h);
        for (auto &x : snap->te) RemoveTextEditTextChangedEventHandler(el, x.h);
        for (auto &x : snap->ch) RemoveChangesEventHandler(el, x.h);
        for (auto &x : snap->nf) RemoveNotificationEventHandler(el, x.h);
        for (auto &x : snap->at) RemoveActiveTextPositionChangedEventHandler(el, x.h);
        g_u.end();
        g->Release();
        return S_OK;
    }
    HRESULT WINAPI get_ConnectionRecoveryBehavior(int *opt) override
    {
        if (!opt || !tt_mem_writable(opt, sizeof *opt)) return E_POINTER;
        *opt = __atomic_load_n(&conn_recovery_, __ATOMIC_ACQUIRE);
        return S_OK;
    }
    HRESULT WINAPI put_ConnectionRecoveryBehavior(int opt) override
    {
        if (opt != 0 && opt != 1) return E_INVALIDARG;
        __atomic_store_n(&conn_recovery_, opt, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI get_CoalesceEvents(int *opt) override
    {
        if (!opt || !tt_mem_writable(opt, sizeof *opt)) return E_POINTER;
        *opt = __atomic_load_n(&coalesce_events_, __ATOMIC_ACQUIRE);
        return S_OK;
    }
    HRESULT WINAPI put_CoalesceEvents(int opt) override
    {
        if (opt != 0 && opt != 1) return E_INVALIDARG;
        __atomic_store_n(&coalesce_events_, opt, __ATOMIC_RELEASE);
        return S_OK;
    }
    HRESULT WINAPI AddActiveTextPositionChangedEventHandler(IUIAutomationElement_ *el, int scope,
                                                            IUIAutomationCacheRequest_ *,
                                                            IUIAutomationActiveTextPositionChangedEventHandler_ *handler) override
    {
        if (!el || !handler) return E_POINTER;
        if (!tt_probe_com_iface(el, 3, true) || !tt_probe_com_iface(handler, 4, true)) return E_INVALIDARG;
        UiaEventSub *sub = new (std::nothrow) UiaEventSub();
        if (!sub) return E_OUTOFMEMORY;
        tt::UnwindUndo sub_undo(sub, [](void *p) { static_cast<UiaEventSub *>(p)->release(); });
        sub->event_id = EVT_ActiveTextPositionChanged;
        sub->scope = scope;
        sub->is_v8_sub = is_v8_;
        { tt::AppCall app; handler->AddRef(); }
        sub->com_activetext_handler = handler;
        if (!capture_com_element_root(el, sub)) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool inserted = insert_event_locked(sub);
        pthread_mutex_unlock(&g_uia_lock);
        if (!inserted) { sub_undo.end(); sub->release(); return E_OUTOFMEMORY; }
        sub_undo.end();
        uia_com_event_hook_inc();
        return S_OK;
    }
    HRESULT WINAPI RemoveActiveTextPositionChangedEventHandler(IUIAutomationElement_ *el,
                                                               IUIAutomationActiveTextPositionChangedEventHandler_ *handler) override
    {
        if (!handler) return S_OK;
        HWND el_hwnd = nullptr;
        IRawElementProviderSimple_ *el_prov = nullptr;
        if (el) {
            if (UiaNode *n = acquire_node_from_com_element(el)) {
                bool disc = false;
                snapshot_node_provider(n, &el_prov, &el_hwnd, &disc);
                n->Release();
            }
        }
        tt::Box<std::vector<UiaEventSub *>, drop_event_subs> removed;
        if (!removed) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        pthread_mutex_lock(&g_uia_lock);
        bool ok = take_matching_events_locked(removed.p, [&](UiaEventSub *s) {
            return s->com_activetext_handler == handler && sub_matches_element(s, el_hwnd, el_prov);
        });
        pthread_mutex_unlock(&g_uia_lock);
        if (!ok) { if (el_prov) tt::com_release_safe(el_prov); return E_OUTOFMEMORY; }
        uia_com_event_hook_dec((int)removed->size());
        if (el_prov) tt::com_release_safe(el_prov);
        drop_event_subs(removed.p);
        return S_OK;
    }
};

static bool g_uia_mta_held;
static void uia_ensure_mta(void)
{
    /* Win11 26100 (sweep119): first CUIAutomation creation brings up and holds the process implicit MTA past Release(). */
    if (!__atomic_load_n(&g_uia_mta_held, __ATOMIC_ACQUIRE)) {
        tt_com_mta_usage(1);
        if (__atomic_exchange_n(&g_uia_mta_held, true, __ATOMIC_ACQ_REL))
            tt_com_mta_usage(-1);
    }
}

HRESULT create_uiautomation(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    CUIAutomationImpl *obj = new (std::nothrow) CUIAutomationImpl(false);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    if (hr >= 0) uia_ensure_mta();
    return hr;
}

HRESULT create_uiautomation8(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
    *out = nullptr;
    CUIAutomationImpl *obj = new (std::nothrow) CUIAutomationImpl(true);
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    if (hr >= 0) uia_ensure_mta();
    return hr;
}

class UiaClassFactory final : public tt::Com<UiaClassFactory, IClassFactory_uia_> {
    bool is_v8_;
public:
    explicit UiaClassFactory(bool v8) : is_v8_(v8) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        return qi(iid, out, { &IID_IClassFactory });
    }
    HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        return is_v8_ ? create_uiautomation8(iid, out) : create_uiautomation(iid, out);
    }
    HRESULT WINAPI LockServer(BOOL) override { return S_OK; }
};

} // namespace

TT_COM_CLASS(CUIAutomation, CLSID_CUIAutomation_, create_uiautomation)
TT_COM_CLASS(CUIAutomation8, CLSID_CUIAutomation8_, create_uiautomation8)

/* ------------------------------------------------------------------ exported C APIs */

static WINAPI BOOL tt_UiaClientsAreListening(void)
{
    return __atomic_load_n(&g_event_listener_count, __ATOMIC_ACQUIRE) > 0 ? TRUE : FALSE;
}

static WINAPI int tt_UiaLookupId(int type, const GUID *guid)
{
    if (!guid || !tt_mem_readable(guid, sizeof *guid)) return 0;
    GUID g = {};
    memcpy(&g, guid, sizeof g);
    auto scan = [&](const tt_uia_id *t, size_t n) -> int {
        for (size_t i = 0; i < n; ++i)
            if (!memcmp(&t[i].guid, &g, sizeof g)) return t[i].id;
        return 0;
    };
    switch (type) {
    case 0: { /* AutomationIdentifierType_Property */
        int id = scan(uia_property_ids, sizeof uia_property_ids / sizeof *uia_property_ids);
        return id ? id : scan(uia_extra_property_ids, sizeof uia_extra_property_ids / sizeof *uia_extra_property_ids);
    }
    case 1: { /* AutomationIdentifierType_Pattern */
        int id = scan(uia_pattern_ids, sizeof uia_pattern_ids / sizeof *uia_pattern_ids);
        return id ? id : scan(uia_extra_pattern_ids, sizeof uia_extra_pattern_ids / sizeof *uia_extra_pattern_ids);
    }
    case 2: /* AutomationIdentifierType_Event */
        return scan(uia_event_ids, sizeof uia_event_ids / sizeof *uia_event_ids);
    case 3: /* AutomationIdentifierType_ControlType */
        return scan(uia_controltype_ids, sizeof uia_controltype_ids / sizeof *uia_controltype_ids);
    case 4: /* AutomationIdentifierType_TextAttribute */
        return scan(uia_extra_textattr_ids, sizeof uia_extra_textattr_ids / sizeof *uia_extra_textattr_ids);
    default:
        return 0;
    }
}

static WINAPI HRESULT tt_UiaGetReservedMixedAttributeValue(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
    *out = static_cast<tt::IUnknown *>(&g_uia_mixed);
    return S_OK;
}

static WINAPI HRESULT tt_UiaGetReservedNotSupportedValue(void **out)
{
    if (!out || !tt_mem_writable(out, sizeof *out)) return E_INVALIDARG;
    *out = static_cast<tt::IUnknown *>(&g_uia_not_supported);
    return S_OK;
}

static WINAPI LRESULT tt_UiaReturnRawElementProvider(HWND hwnd, WPARAM wParam, LPARAM lParam, IRawElementProviderSimple_ *elprov)
{
    if (!wParam && !lParam && !elprov) {
        /* Detach any outstanding tokens for this HWND (zero-alloc intrusive unlink) */
        UiaLresNode *drop = nullptr;
        pthread_mutex_lock(&g_uia_lock);
        for (size_t b = 0; b < kLresBuckets; ++b) {
            UiaLresNode **pp = &g_lres_buckets[b];
            while (*pp) {
                if (!hwnd || (*pp)->hwnd == hwnd) {
                    UiaLresNode *rm = *pp;
                    *pp = rm->next;
                    rm->next = drop;
                    drop = rm;
                } else {
                    pp = &(*pp)->next;
                }
            }
        }
        pthread_mutex_unlock(&g_uia_lock);
        lres_release_list(drop);
        tt_set_last_error(0);
        return 0;
    }

    if ((LONG)lParam != (LONG)UiaRootObjectId_ || !tt_probe_com_iface(elprov, 7, true))
        return 0;

    ProviderHolder *holder = ProviderHolder::create(elprov);
    if (!holder) return 0;
    UiaLresNode *node = new (std::nothrow) UiaLresNode{ 0, hwnd, holder, nullptr };
    if (!node) { holder->release(); return 0; }

    LRESULT tok = 0;
    pthread_mutex_lock(&g_uia_lock);
    for (;;) {
        uint32_t cand = g_lres_next++;
        if (g_lres_next >= 0x7FFFFFFEu) g_lres_next = 0x00100001u;
        if (!lres_contains_locked((LRESULT)cand)) { tok = (LRESULT)cand; break; }
    }
    node->tok = tok;
    size_t bk = lres_bucket(tok);
    node->next = g_lres_buckets[bk];
    g_lres_buckets[bk] = node;
    pthread_mutex_unlock(&g_uia_lock);
    return tok;
}

static WINAPI HRESULT tt_UiaHostProviderFromHwnd(HWND hwnd, IRawElementProviderSimple_ **elprov)
{
    tt_set_last_error(0);
    if (!elprov || !tt_mem_writable(elprov, sizeof *elprov)) return E_INVALIDARG;
    *elprov = nullptr;
    if (!hwnd) return E_INVALIDARG;
    if (!is_valid_hwnd(hwnd)) return (HRESULT)0x80040201u /* UIA_E_ELEMENTNOTAVAILABLE */;
    IRawElementProviderSimple_ *prov = new (std::nothrow) UiaHwndHostProvider(hwnd);
    if (!prov) return E_OUTOFMEMORY;
    if (!uia_poke(elprov, prov)) { prov->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_UiaProviderFromIAccessible(IAccessible_uia_ *acc, LONG child_id, DWORD flags, IRawElementProviderSimple_ **elprov)
{
    if (!elprov) return E_POINTER;
    if (!tt_mem_writable(elprov, sizeof *elprov)) return E_INVALIDARG;
    *elprov = nullptr;
    if (!tt_probe_com_iface(acc, 28, true)) return E_INVALIDARG;
    if (flags != UIA_PFIA_DEFAULT_ && flags != UIA_PFIA_UNWRAP_BRIDGE_) return E_INVALIDARG;
    IRawElementProviderSimple_ *prov = new (std::nothrow) UiaIAccessibleProvider(acc, child_id);
    if (!prov) return E_OUTOFMEMORY;
    if (!uia_poke(elprov, prov)) { prov->Release(); return E_POINTER; }
    return S_OK;
}

static WINAPI BOOL tt_UiaHasServerSideProvider(HWND hwnd)
{
    if (!hwnd || !tt_window_get(hwnd)) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Bu /* STATUS_INVALID_CID */);
        return FALSE;
    }
    IRawElementProviderSimple_ *p = query_hwnd_server_provider(hwnd);
    if (!p) return FALSE;
    int opts = 0;
    HRESULT hr = E_FAIL;
    if (tt_probe_com_iface(p, 4, true)) { tt::AppCall app; hr = p->get_ProviderOptions(&opts); }
    { tt::AppCall app; p->Release(); }
    return (hr == S_OK && (opts & ProvOpt_ServerSideProvider)) ? TRUE : FALSE;
}

static WINAPI HRESULT tt_UiaNodeFromProvider(IRawElementProviderSimple_ *elprov, void **huianode)
{
    if (!huianode || !tt_mem_writable(huianode, sizeof *huianode)) return E_INVALIDARG;
    *huianode = nullptr;
    if (!tt_probe_com_iface(elprov, 7, true)) return E_INVALIDARG;

    /* Real Windows requires a successful get_ProviderOptions before creating a node (uiautomation.c:6508) */
    int opts = 0;
    HRESULT ohr;
    { tt::AppCall app; ohr = elprov->get_ProviderOptions(&opts); }
    if (ohr < 0) return ohr;

    HWND h = nullptr;
    VARIANT hv = {};
    HRESULT ghr = E_FAIL;
    { tt::AppCall app; ghr = elprov->GetPropertyValue(PROP_NativeWindowHandle, &hv); }
    if (ghr == S_OK) {
        if (hv.vt == VT_I4 && hv.lVal) h = (HWND)(uintptr_t)(uint32_t)hv.lVal;
        tt_VariantClear(&hv);
    }
    if (!h) {
        IRawElementProviderSimple_ *host = nullptr;
        HRESULT hhr = E_FAIL;
        { tt::AppCall app; hhr = elprov->get_HostRawElementProvider(&host); }
        if (hhr == S_OK && host) {
            tt::UnwindUndo host_u(host, uia_unwind_release);
            if (tt_probe_com_iface(host, 7, true)) {
                VARIANT *hhv = static_cast<VARIANT *>(tt_heap_alloc(sizeof(VARIANT), true));
                if (hhv) {
                    tt_VariantInit(hhv);
                    tt::UnwindUndo hhv_u(hhv, uia_unwind_var);
                    { tt::AppCall app; ghr = host->GetPropertyValue(PROP_NativeWindowHandle, hhv); }
                    if (ghr == S_OK && hhv->vt == VT_I4 && hhv->lVal)
                        h = (HWND)(uintptr_t)(uint32_t)hhv->lVal;
                    hhv_u.end();
                    uia_unwind_var(hhv);
                }
            }
            host_u.end();
            tt::com_release_safe(host);
        }
    }

    UiaNode *node = UiaNode::create(elprov, h);
    if (!node) return E_OUTOFMEMORY;
    void *hn = static_cast<void *>(node);
    if (!uia_poke(huianode, hn)) { tt_UiaNodeRelease(hn); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_UiaNodeFromHandle(HWND hwnd, void **huianode)
{
    if (!huianode || !tt_mem_writable(huianode, sizeof *huianode)) return E_INVALIDARG;
    *huianode = nullptr;
    if (!hwnd) return E_INVALIDARG;
    if (!is_valid_hwnd(hwnd)) return (HRESULT)0x80040201u /* UIA_E_ELEMENTNOTAVAILABLE */;

    IRawElementProviderSimple_ *main_p = query_hwnd_server_provider(hwnd);
    if (!main_p) main_p = invoke_provider_callback(hwnd, 1 /* ProviderType_Proxy */);
    tt::UnwindUndo main_u(main_p, uia_unwind_release);
    IRawElementProviderSimple_ *hwnd_p = invoke_provider_callback(hwnd, 0 /* ProviderType_BaseHwnd */);
    tt::UnwindUndo hwnd_u(hwnd_p, uia_unwind_release);
    IRawElementProviderSimple_ *nc_p = invoke_provider_callback(hwnd, 2 /* ProviderType_NonClientArea */);
    tt::UnwindUndo nc_u(nc_p, uia_unwind_release);
    if (!main_p && !hwnd_p) {
        HRESULT hr = tt_UiaHostProviderFromHwnd(hwnd, &hwnd_p);
        hwnd_u.held(hwnd_p);
        if (hr < 0 || !hwnd_p) {
            nc_u.end();
            tt::com_release_safe(nc_p);
            hwnd_u.end();
            tt::com_release_safe(hwnd_p);
            main_u.end();
            return hr < 0 ? hr : E_FAIL;
        }
    }

    UiaNode *node = UiaNode::create(main_p ? main_p : hwnd_p, hwnd,
                                    nc_p, main_p ? hwnd_p : nullptr, !main_p);
    tt::UnwindUndo node_u(node, uia_unwind_node_release);
    nc_u.end();
    tt::com_release_safe(nc_p);
    hwnd_u.end();
    tt::com_release_safe(hwnd_p);
    main_u.end();
    tt::com_release_safe(main_p);
    node_u.end();
    if (!node) return E_OUTOFMEMORY;
    void *hn = static_cast<void *>(node);
    if (!uia_poke(huianode, hn)) { tt_UiaNodeRelease(hn); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_UiaGetRootNode(void **huianode)
{
    if (!huianode || !tt_mem_writable(huianode, sizeof *huianode)) return E_INVALIDARG;
    *huianode = nullptr;
    HWND desk = get_desktop_hwnd();
    if (!desk) return E_FAIL;
    return tt_UiaNodeFromHandle(desk, huianode);
}

static WINAPI BOOL tt_UiaNodeRelease(void *huianode)
{
    if (!huianode) return FALSE;
    UiaNode *cand = static_cast<UiaNode *>(huianode);
    ProviderHolder *old = nullptr, *old_nc = nullptr, *old_hw = nullptr;
    bool found = false;
    bool destroy = false;
    pthread_mutex_lock(&g_uia_lock);
    if (g_live_nodes.find(cand) != g_live_nodes.end()) {
        found = true;
        if (__atomic_sub_fetch(&cand->refs_, 1, __ATOMIC_ACQ_REL) == 0) {
            g_live_nodes.erase(cand);
            old = cand->prov_holder; cand->prov_holder = nullptr;
            old_nc = cand->nc_holder; cand->nc_holder = nullptr;
            old_hw = cand->hwnd_holder; cand->hwnd_holder = nullptr;
            destroy = true;
        }
    }
    pthread_mutex_unlock(&g_uia_lock);
    if (!found) return FALSE;
    if (destroy) {
        delete cand;
        tt::UnwindUndo hw_u(old_hw, uia_unwind_holder);
        tt::UnwindUndo nc_u(old_nc, uia_unwind_holder);
        if (old) old->release();
        nc_u.end();
        if (old_nc) old_nc->release();
        hw_u.end();
        if (old_hw) old_hw->release();
    }
    return TRUE;
}

static WINAPI HRESULT tt_UiaHUiaNodeFromVariant(VARIANT *in_val, void **huianode)
{
    if (!in_val || !huianode || !tt_mem_readable(in_val, sizeof *in_val) || !tt_mem_writable(huianode, sizeof *huianode))
        return E_INVALIDARG;
    *huianode = nullptr;

    VARIANT v = {};
    memcpy(&v, in_val, sizeof v);
    constexpr VARTYPE ptr_vt = TT_64 ? VT_I8 : VT_I4;
    if (v.vt != VT_UNKNOWN && v.vt != ptr_vt) return E_INVALIDARG;

    void *raw = nullptr;
    if (v.vt == VT_UNKNOWN) raw = (void *)v.punkVal;
    else raw = TT_64 ? (void *)(intptr_t)v.llVal : (void *)(intptr_t)v.lVal;

    if (!raw) return S_OK;
    UiaNode *node = acquire_node(raw);
    if (!node && v.vt == VT_UNKNOWN && tt_probe_com_iface(v.punkVal, 3, true)) {
        IRawElementProviderSimple_ *p = nullptr;
        HRESULT qhr = uia_qi_local(v.punkVal, IID_IRawElementProviderSimple_, &p);
        if (qhr == S_OK && p) {
            tt::UnwindUndo p_u(p, uia_unwind_release);
            void *hn = nullptr;
            HRESULT hr = tt_UiaNodeFromProvider(p, &hn);
            tt::UnwindUndo hn_u(hn, uia_unwind_node_release);
            p_u.end();
            tt::com_release_safe(p);
            hn_u.end();
            if (hr == S_OK && hn && !uia_poke(huianode, hn)) {
                tt_UiaNodeRelease(hn);
                return E_POINTER;
            }
            return hr;
        }
    }
    if (!node) return E_INVALIDARG;
    void *hn = static_cast<void *>(node);
    if (!uia_poke(huianode, hn)) { tt_UiaNodeRelease(hn); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_UiaGetPropertyValue(void *huianode, int prop_id, VARIANT *out_val)
{
    if (!out_val || !tt_mem_writable(out_val, sizeof *out_val)) return E_INVALIDARG;
    VARIANT empty = {};
    tt_VariantInit(&empty);
    memcpy(out_val, &empty, sizeof empty);

    UiaNode *node = acquire_node(huianode);
    if (!node) return E_INVALIDARG;

    IRawElementProviderSimple_ *prov = nullptr, *nc_p = nullptr, *hw_p = nullptr;
    HWND hwnd = nullptr;
    bool disc = false;
    snapshot_node_provider(node, &prov, &hwnd, &disc);
    if (prop_id == PROP_ProviderDescription)
        snapshot_node_extra_providers(node, &nc_p, &hw_p, nullptr, nullptr);
    uint64_t uid = node->uid;
    bool prov_is_hw = node->prov_is_base_hwnd;
    node->Release();

    if (disc) {
        tt::com_release_safe(prov);
        tt::com_release_safe(nc_p);
        tt::com_release_safe(hw_p);
        return UIA_E_ELEMENTNOTAVAILABLE_;
    }

    /* a provider may raise: its references, the variants and the nodes go back (heap-boxed: no stack pointers in CallRefs) */
    auto var_drop = [](void *v) {
        if (!v) return;
        auto *x = static_cast<VARIANT *>(v);
        VARIANT tmp = *x;
        delete x;
        if (!tt_unwind_ending) tt_VariantClear(&tmp);
    };
    tt::CallRefs refs;
    refs.hold(prov, uia_unwind_release);
    refs.hold(nc_p, uia_unwind_release);
    refs.hold(hw_p, uia_unwind_release);
    VARIANT *res_p = new (std::nothrow) VARIANT{};
    if (!res_p) return E_OUTOFMEMORY;
    refs.hold(res_p, var_drop);
    VARIANT &res = *res_p;
    HRESULT hr = get_provider_property(prov, hwnd, prop_id, res_p);
    if (hr == S_OK && prop_id == PROP_ProviderDescription) {
        VARIANT *nc_vp = new (std::nothrow) VARIANT{};
        VARIANT *hw_vp = new (std::nothrow) VARIANT{};
        if (!nc_vp || !hw_vp) { delete nc_vp; delete hw_vp; return E_OUTOFMEMORY; }
        tt_VariantInit(nc_vp);
        tt_VariantInit(hw_vp);
        refs.hold(nc_vp, var_drop);
        refs.hold(hw_vp, var_drop);
        if (nc_p && tt_probe_com_slots(nc_p, {5})) { tt::AppCall app; nc_p->GetPropertyValue(PROP_ProviderDescription, nc_vp); }
        if (hw_p && tt_probe_com_slots(hw_p, {5})) { tt::AppCall app; hw_p->GetPropertyValue(PROP_ProviderDescription, hw_vp); }
        const WCHAR *main_raw = res.vt == VT_BSTR ? res.bstrVal : nullptr;
        const WCHAR *nc_raw = nc_vp->vt == VT_BSTR ? nc_vp->bstrVal : nullptr;
        const WCHAR *hw_raw = hw_vp->vt == VT_BSTR ? hw_vp->bstrVal : nullptr;
        if (prov_is_hw) {
            if (!hw_raw && main_raw) {
                size_t mlen = 0;
                if (tt_safe_wcsnlen(main_raw, 6, &mlen) &&
                    !(mlen >= 5 && main_raw[0] == '[' && main_raw[1] == 'p' && main_raw[2] == 'i' && main_raw[3] == 'd' && main_raw[4] == ':'))
                    hw_raw = main_raw;
            }
            static const WCHAR kHwndW[] = { 'H','w','n','d',0 };
            main_raw = kHwndW;
        }
        bool nested_main = false;
        bool main_parent_link = false;
        if (hwnd && !prov_is_hw && prov && tt_probe_com_slots(prov, {3})) {
            int opts = 0;
            HRESULT ohr = E_FAIL;
            { tt::AppCall app; ohr = prov->get_ProviderOptions(&opts); }
            if (ohr == S_OK && (opts & ProvOpt_ServerSideProvider)) {
                nested_main = true;
                HWND par = get_parent_hwnd(hwnd);
                main_parent_link = (!par || par == get_desktop_hwnd());
            }
        }
        BSTR formatted = format_provider_description(hwnd, main_raw, nc_raw, hw_raw, nested_main, main_parent_link);
        refs.undo(hw_vp);
        refs.undo(nc_vp);
        tt_VariantClear(res_p);
        if (formatted) { res.vt = VT_BSTR; res.bstrVal = formatted; }
        refs.undo(hw_p);
        refs.undo(nc_p);
        if (!formatted) return E_OUTOFMEMORY;
    } else {
        refs.undo(hw_p);
        refs.undo(nc_p);
    }
    if (hr == S_OK && res.vt == VT_EMPTY && prop_id == PROP_RuntimeId) {
        SAFEARRAY *sa = nullptr;
        if (prov && tt_probe_com_slots(prov, {0})) {
            IRawElementProviderFragment_ *frag = nullptr;
            HRESULT qhr = uia_qi_local(prov, IID_IRawElementProviderFragment_, &frag);
            if (qhr == S_OK && frag) {
                refs.hold(frag, uia_unwind_release);
                if (tt_probe_com_slots(frag, {4})) { tt::AppCall app; frag->GetRuntimeId(&sa); }
                refs.undo(frag);
            }
        }
        if (!sa) {
            int ids[3] = { UiaAppendRuntimeId_, (int)tt_win_id(getpid()), (int)(uid & 0x7FFFFFFFu) };
            sa = make_int_safearray(ids, 3);
        }
        if (sa) { res.vt = (VARTYPE)(VT_ARRAY | VT_I4); res.parray = sa; }
    }
    void *out_hn = nullptr;
    if (hr == S_OK && is_element_prop(prop_id) && res.vt == VT_UNKNOWN && res.punkVal &&
        tt_probe_com_slots(res.punkVal, {0})) {
        IRawElementProviderSimple_ *sub_prov = nullptr;
        HRESULT qhr = uia_qi_local(res.punkVal, IID_IRawElementProviderSimple_, &sub_prov);
        if (qhr == S_OK && sub_prov) {
            refs.hold(sub_prov, uia_unwind_release);
            void *child_hn = nullptr;
            HRESULT nhr = tt_UiaNodeFromProvider(sub_prov, &child_hn);
            if (nhr == S_OK && child_hn) {
                out_hn = child_hn;
                refs.hold(out_hn, uia_unwind_node_release);
            }
            refs.undo(sub_prov);
            tt_VariantClear(res_p);
            if (out_hn) {
                if (TT_64) { res.vt = VT_I8; res.llVal = (LONGLONG)(intptr_t)out_hn; }
                else { res.vt = VT_I4; res.lVal = (LONG)(intptr_t)out_hn; }
            }
        }
    } else if (hr == S_OK && is_element_array_prop(prop_id) && res.vt == (VT_ARRAY | VT_UNKNOWN) && res.parray) {
        LONG lb = 0, ub = -1;
        auto *hns_p = new (std::nothrow) std::vector<void *>();
        if (!hns_p) return E_OUTOFMEMORY;
        refs.hold(hns_p, [](void *v) {
            auto *nodes = static_cast<std::vector<void *> *>(v);
            for (void *hn : *nodes) tt_UiaNodeRelease(hn);
            delete nodes;
        });
        std::vector<void *> &hns = *hns_p;
        if (sa_get_lbound(res.parray, 1, &lb) == S_OK && sa_get_ubound(res.parray, 1, &ub) == S_OK && ub >= lb) {
            size_t count = (size_t)((int64_t)ub - (int64_t)lb + 1);
            for (size_t i = 0; i < count; ++i) {
                LONG idx = lb + (LONG)i;
                tt::IUnknown *u = nullptr;
                if (sa_get_elem(res.parray, &idx, &u) == S_OK && u) {
                    refs.hold(u, uia_unwind_release);
                    if (tt_probe_com_slots(u, {0})) {
                        IRawElementProviderSimple_ *sub_prov = nullptr;
                        HRESULT qhr = uia_qi_local(u, IID_IRawElementProviderSimple_, &sub_prov);
                        if (qhr == S_OK && sub_prov) {
                            refs.hold(sub_prov, uia_unwind_release);
                            void *child_hn = nullptr;
                            if (tt_UiaNodeFromProvider(sub_prov, &child_hn) == S_OK && child_hn) hns.push_back(child_hn);
                            refs.undo(sub_prov);
                        }
                    }
                    refs.undo(u);
                }
            }
        }
        tt_VariantClear(res_p);
        SAFEARRAY *nsa = sa_create_vec(VT_UNKNOWN, 0, (ULONG)hns.size());
        if (nsa) {
            bool ok = true;
            for (size_t i = 0; i < hns.size(); ++i) {
                LONG idx = (LONG)i;
                if (sa_put_elem(nsa, &idx, hns[i]) < 0) { ok = false; break; }
            }
            if (ok) {
                res.vt = (VARTYPE)(VT_ARRAY | VT_UNKNOWN);
                res.parray = nsa;
            } else {
                sa_destroy(nsa);
                hr = E_OUTOFMEMORY;
            }
        } else {
            hr = E_OUTOFMEMORY;
        }
        refs.undo(hns_p);
    }
    refs.undo(prov);
    if (hr == S_OK) {
        VARIANT out = res;
        if (!uia_poke(out_val, out)) return E_POINTER;
        res.vt = VT_EMPTY;
        if (out_hn) refs.give(out_hn);
    }
    return hr;
}

static WINAPI HRESULT tt_UiaGetRuntimeId(void *huianode, SAFEARRAY **runtime_id)
{
    if (!runtime_id || !tt_mem_writable(runtime_id, sizeof *runtime_id)) return E_INVALIDARG;
    *runtime_id = nullptr;

    UiaNode *node = acquire_node(huianode);
    if (!node) return E_INVALIDARG;

    IRawElementProviderSimple_ *prov = nullptr;
    HWND hwnd = nullptr;
    bool disc = false;
    snapshot_node_provider(node, &prov, &hwnd, &disc);
    uint64_t uid = node->uid;
    node->Release();

    if (disc) { tt::com_release_safe(prov); return UIA_E_ELEMENTNOTAVAILABLE_; }

    SAFEARRAY *sa = nullptr;
    if (prov) {
        tt::UnwindUndo prov_u(prov, uia_unwind_release);
        if (tt_probe_com_slots(prov, {0})) {
            IRawElementProviderFragment_ *frag = nullptr;
            HRESULT qhr = uia_qi_local(prov, IID_IRawElementProviderFragment_, &frag);
            if (qhr == S_OK && frag) {
                tt::UnwindUndo frag_u(frag, uia_unwind_release);
                if (tt_probe_com_slots(frag, {4})) { tt::AppCall app; frag->GetRuntimeId(&sa); }
                tt::UnwindUndo sa_u(sa, uia_unwind_sa_destroy);
                frag_u.end();
                tt::com_release_safe(frag);
                prov_u.end();
                tt::com_release_safe(prov);
                sa_u.end();
                prov = nullptr;
            }
        }
        if (prov) {
            prov_u.end();
            tt::com_release_safe(prov);
        }
    }
    if (!sa && hwnd) {
        int ids[2] = { 42, (int)(intptr_t)hwnd };
        sa = make_int_safearray(ids, 2);
    }
    if (!sa) {
        int ids[3] = { UiaAppendRuntimeId_, (int)tt_win_id(getpid()), (int)(uid & 0x7FFFFFFFu) };
        sa = make_int_safearray(ids, 3);
    }
    if (!sa) return E_OUTOFMEMORY;
    if (!uia_poke(runtime_id, sa)) { sa_destroy(sa); return E_POINTER; }
    return S_OK;
}

static WINAPI HRESULT tt_UiaGetUpdatedCache(void *huianode, UiaCacheRequest_ *cache_req, int normalize_state,
                                            UiaCondition_ *normalize_cond, SAFEARRAY **out_req, BSTR *tree_struct)
{
    if (!huianode || !cache_req || !out_req || !tree_struct ||
        !tt_mem_readable(cache_req, sizeof *cache_req) ||
        !tt_mem_writable(out_req, sizeof *out_req) ||
        !tt_mem_writable(tree_struct, sizeof *tree_struct))
        return E_INVALIDARG;

    *out_req = nullptr;
    *tree_struct = nullptr;

    UiaNode *node = acquire_node(huianode);
    if (!node) return E_INVALIDARG;

    UiaCacheRequest_ cr = {};
    memcpy(&cr, cache_req, sizeof cr);
    size_t pbytes = 0;
    if (cr.cProperties < 0 ||
        (cr.cProperties > 0 && (__builtin_mul_overflow((size_t)cr.cProperties, sizeof(int), &pbytes) || !cr.pProperties || !tt_mem_readable(cr.pProperties, pbytes)))) {
        node->Release();
        return E_INVALIDARG;
    }

    tt::UnwindUndo node_u(node, uia_unwind_node);
    tt::BoxVec<int> props;
    if (!props.v) { node_u.end(); node->Release(); return E_OUTOFMEMORY; }
    if (cr.cProperties > 0) {
        if (!tt::try_vec_grow(*props.v, (size_t)cr.cProperties)) { node_u.end(); node->Release(); return E_OUTOFMEMORY; }
        props.v->resize((size_t)cr.cProperties);
        if (!tt_peek_copy(props.v->data(), cr.pProperties, pbytes)) { node_u.end(); node->Release(); return E_INVALIDARG; }
    }

    const UiaCondition_ *cond = nullptr;
    switch (normalize_state) {
    case Norm_None:   cond = nullptr; break;
    case Norm_View:   cond = cr.pViewCondition; break;
    case Norm_Custom: cond = normalize_cond; break;
    default:          node_u.end(); node->Release(); return E_INVALIDARG;
    }

    void *target = huianode;
    void *owned_target = nullptr;
    tt::UnwindUndo owned_u(nullptr, uia_unwind_node);
    if (cond && !eval_condition(target, cond, 0)) {
        /* Walk upward until normalized condition holds */
        tt::Box<std::unordered_set<UiaNodeKey, UiaNodeKeyHash>> up_seen;
        if (!up_seen) { node_u.end(); node->Release(); return E_OUTOFMEMORY; }
        void *cur = navigate_one_step(target, Nav_Parent);
        owned_u.held(cur);
        bool matched = false;
        while (cur) {
            UiaNodeKey k = uia_node_key(cur);
            if ((k.prov || k.hwnd) && !up_seen->insert(k).second) break;
            if (eval_condition(cur, cond, 0)) { matched = true; break; }
            void *p = navigate_one_step(cur, Nav_Parent);
            void *old = cur;
            cur = p;
            owned_u.held(cur);
            tt_UiaNodeRelease(old);
        }
        if (!matched) {
            owned_u.end();
            if (cur) tt_UiaNodeRelease(cur);
            node_u.end();
            node->Release();
            BSTR empty_ts = bstr_lit(u"");
            if (!empty_ts) return E_OUTOFMEMORY;
            if (!uia_poke(tree_struct, empty_ts)) { tt_SysFreeString(empty_ts); return E_POINTER; }
            return S_OK;
        }
        owned_target = cur;
        target = cur;
    }

    HRESULT hr = build_scoped_cache(target, cr.Scope, cr.pViewCondition, *props.v, out_req, tree_struct);
    owned_u.end();
    if (owned_target) tt_UiaNodeRelease(owned_target);
    node_u.end();
    node->Release();
    return hr;
}

static WINAPI HRESULT tt_UiaNavigate(void *huianode, int dir, UiaCondition_ *nav_condition,
                                     UiaCacheRequest_ *cache_req, SAFEARRAY **out_req, BSTR *tree_struct)
{
    if (!huianode || !cache_req || !out_req || !tree_struct ||
        !tt_mem_writable(out_req, sizeof *out_req) || !tt_mem_writable(tree_struct, sizeof *tree_struct))
        return E_INVALIDARG;
    if (dir < Nav_Parent || dir > Nav_LastChild) return E_INVALIDARG;

    *out_req = nullptr;
    *tree_struct = nullptr;

    UiaNode *node = acquire_node(huianode);
    if (!node) return E_INVALIDARG;
    node->Release();

    tt::Box<std::unordered_set<UiaNodeKey, UiaNodeKeyHash>> nav_seen;
    if (!nav_seen) return E_OUTOFMEMORY;
    void *cur = navigate_one_step(huianode, dir);
    tt::UnwindUndo cur_u(cur, uia_unwind_node);
    bool matched = false;
    while (cur) {
        UiaNodeKey k = uia_node_key(cur);
        if ((k.prov || k.hwnd) && !nav_seen->insert(k).second) break;
        if (!nav_condition || eval_condition(cur, nav_condition, 0)) { matched = true; break; }
        int step = (dir == Nav_FirstChild) ? Nav_NextSibling : (dir == Nav_LastChild ? Nav_PreviousSibling : dir);
        void *next = navigate_one_step(cur, step);
        void *old = cur;
        cur = next;
        cur_u.held(cur);
        tt_UiaNodeRelease(old);
    }
    if (!matched) {
        cur_u.end();
        if (cur) tt_UiaNodeRelease(cur);
        BSTR empty_ts = bstr_lit(u"");
        if (!empty_ts) return E_OUTOFMEMORY;
        if (!uia_poke(tree_struct, empty_ts)) { tt_SysFreeString(empty_ts); return E_POINTER; }
        return S_OK;
    }

    HRESULT hr = tt_UiaGetUpdatedCache(cur, cache_req, Norm_None, nullptr, out_req, tree_struct);
    cur_u.end();
    tt_UiaNodeRelease(cur);
    return hr;
}

struct UiaFindState {
    UiaNode *root = nullptr;
    std::vector<int> props;
    std::vector<void *> matched;
    std::unordered_set<UiaNodeKey, UiaNodeKeyHash> seen;
    std::unordered_set<UiaNodeKey, UiaNodeKeyHash> up_seen;
    SAFEARRAY *req_sa = nullptr;
    SAFEARRAY *off_sa = nullptr;
    SAFEARRAY *ts_sa = nullptr;
    VARIANT cur_var = {};
    bool has_var = false;
    bool oom = false;
};

static void uia_cleanup_find(void *p)
{
    auto *fs = static_cast<UiaFindState *>(p);
    if (!fs) return;
    tt::UnwindUndo retry(fs, uia_cleanup_find);
    if (fs->has_var) { fs->has_var = false; tt_VariantClear(&fs->cur_var); }
    if (fs->req_sa) { SAFEARRAY *s = fs->req_sa; fs->req_sa = nullptr; sa_destroy(s); }
    if (fs->off_sa) { SAFEARRAY *s = fs->off_sa; fs->off_sa = nullptr; sa_destroy(s); }
    if (fs->ts_sa)  { SAFEARRAY *s = fs->ts_sa;  fs->ts_sa = nullptr;  sa_destroy(s); }
    while (!fs->matched.empty()) {
        void *m = fs->matched.back();
        fs->matched.pop_back();
        tt_UiaNodeRelease(m);
    }
    if (fs->root) { UiaNode *r = fs->root; fs->root = nullptr; r->Release(); }
    retry.end();
    delete fs;
}

static WINAPI HRESULT tt_UiaFind(void *huianode, UiaFindParams_ *find_params, UiaCacheRequest_ *cache_req,
                                 SAFEARRAY **out_req, SAFEARRAY **out_offsets, SAFEARRAY **out_tree_structs)
{
    if (!huianode || !find_params || !cache_req || !out_req || !out_offsets || !out_tree_structs)
        return E_INVALIDARG;

    UiaFindParams_ fp = {};
    UiaCacheRequest_ cr = {};
    if (!tt_probe_peek_copy(&fp, find_params, sizeof fp) ||
        !tt_probe_peek_copy(&cr, cache_req, sizeof cr))
        return E_INVALIDARG;

    size_t pbytes = 0;
    if (cr.cProperties < 0 ||
        (cr.cProperties > 0 && (__builtin_mul_overflow((size_t)cr.cProperties, sizeof(int), &pbytes) ||
                                !cr.pProperties || !tt_mem_readable(cr.pProperties, pbytes))))
        return E_INVALIDARG;

    if (!tt_mem_writable(out_req, sizeof *out_req) ||
        !tt_mem_writable(out_offsets, sizeof *out_offsets) ||
        !tt_mem_writable(out_tree_structs, sizeof *out_tree_structs))
        return E_INVALIDARG;

    UiaNode *root = acquire_node(huianode);
    if (!root) return E_INVALIDARG;

    auto *fs = new (std::nothrow) UiaFindState();
    if (!fs) { root->Release(); return E_OUTOFMEMORY; }
    fs->root = root;
    tt::UnwindUndo fs_undo(fs, uia_cleanup_find);

    if (cr.cProperties > 0) {
        if (!tt::try_vec_grow(fs->props, (size_t)cr.cProperties)) { fs_undo.end(); uia_cleanup_find(fs); return E_OUTOFMEMORY; }
        fs->props.resize((size_t)cr.cProperties);
        if (!tt_probe_peek_copy(fs->props.data(), cr.pProperties, pbytes)) { fs_undo.end(); uia_cleanup_find(fs); return E_INVALIDARG; }
    }

    SAFEARRAY *z = nullptr;
    if (!tt_mem_writable(out_req, sizeof *out_req) ||
        !tt_mem_writable(out_offsets, sizeof *out_offsets) ||
        !tt_mem_writable(out_tree_structs, sizeof *out_tree_structs) ||
        !uia_poke(out_req, z) || !uia_poke(out_offsets, z) || !uia_poke(out_tree_structs, z)) {
        fs_undo.end();
        uia_cleanup_find(fs);
        return E_INVALIDARG;
    }

    using FindKey = UiaNodeKey;
    auto find_key = uia_node_key;
    const int max_depth = fp.MaxDepth;

    auto dfs = [&](auto &&self, void *cur, int depth, bool at_root) -> void {
        if (fs->oom || (fp.FindFirst && !fs->matched.empty()) || tt_stack_ends(65536)) return;
        FindKey key = find_key(cur);
        if (key.prov || key.hwnd) {
            if (fs->seen.count(key)) return;
            if (!tt::try_hash_insert_probe(fs->seen)) { fs->oom = true; return; }
            fs->seen.insert(key);
        }
        bool in_view = !cr.pViewCondition || eval_condition(cur, cr.pViewCondition, 0);
        int cur_depth = at_root ? 0 : (in_view ? depth + 1 : depth);
        if (max_depth >= 0 && cur_depth > max_depth) return;
        bool check_self = (cur != huianode) || !fp.ExcludeRoot;
        if (check_self && in_view &&
            (!fp.pFindCondition || eval_condition(cur, fp.pFindCondition, 0))) {
            UiaNode *m = acquire_node(cur);
            if (m) {
                if (!tt::try_vec_grow(fs->matched, fs->matched.size() + 1)) {
                    tt_UiaNodeRelease(m);
                    fs->oom = true;
                    return;
                }
                fs->matched.push_back(m);
            }
            if (fp.FindFirst) return;
        }
        if (max_depth >= 0 && cur_depth >= max_depth) return;
        void *ch = navigate_one_step(cur, Nav_FirstChild);
        tt::UnwindUndo ch_undo(ch, uia_unwind_node_release);
        while (ch) {
            FindKey ck = find_key(ch);
            if ((ck.prov || ck.hwnd) && fs->seen.count(ck)) {
                void *drop = ch; ch = nullptr; ch_undo.held(nullptr);
                tt_UiaNodeRelease(drop);
                break;
            }
            self(self, ch, cur_depth, false);
            if (fs->oom || (fp.FindFirst && !fs->matched.empty())) {
                void *drop = ch; ch = nullptr; ch_undo.held(nullptr);
                tt_UiaNodeRelease(drop);
                ch_undo.end();
                return;
            }
            void *next = navigate_one_step(ch, Nav_NextSibling);
            void *drop = ch;
            ch = next;
            ch_undo.held(ch);
            tt_UiaNodeRelease(drop);
        }
        ch_undo.end();
    };
    auto node_has_runtime_id = [](UiaNode *n) -> bool {
        if (!n) return false;
        IRawElementProviderSimple_ *prov = nullptr;
        HWND hwnd = nullptr;
        bool disc = false;
        snapshot_node_provider(n, &prov, &hwnd, &disc);
        if (disc || !prov) { tt::com_release_safe(prov); return false; }
        tt::UnwindUndo prov_undo(prov, uia_unwind_release);
        bool has_id = false;
        if (tt_probe_com_slots(prov, {0})) {
            IRawElementProviderFragment_ *frag = nullptr;
            HRESULT qhr = uia_qi_local(prov, IID_IRawElementProviderFragment_, &frag);
            if (qhr == S_OK && frag) {
                tt::UnwindUndo frag_undo(frag, uia_unwind_release);
                SAFEARRAY *sa = nullptr;
                HRESULT rhr = E_FAIL;
                if (tt_probe_com_slots(frag, {4})) { tt::AppCall app; rhr = frag->GetRuntimeId(&sa); }
                if (rhr == S_OK && sa) {
                    SAFEARRAY sa_copy = {};
                    if (tt_probe_peek_copy(&sa_copy, sa, sizeof sa_copy)) {
                        if (sa_copy.cDims == 1 && sa_copy.rgsabound[0].cElements > 0)
                            has_id = true;
                        sa_destroy(sa);
                    }
                }
                frag_undo.end();
                tt::com_release_safe(frag);
            }
        }
        prov_undo.end();
        tt::com_release_safe(prov);
        return has_id;
    };

    auto find_next_sibling_in_view = [&](void *start) -> void * {
        void *cur = acquire_node(start);
        tt::UnwindUndo cur_undo(cur, uia_unwind_node_release);
        fs->up_seen.clear();
        while (cur) {
            FindKey uk = find_key(cur);
            if (uk.prov || uk.hwnd) {
                if (fs->up_seen.count(uk)) break;
                if (!tt::try_hash_insert_probe(fs->up_seen)) { fs->oom = true; break; }
                fs->up_seen.insert(uk);
            }
            void *nx = navigate_one_step(cur, Nav_NextSibling);
            if (nx) {
                tt::UnwindUndo nx_undo(nx, uia_unwind_node_release);
                void *drop = cur; cur = nullptr; cur_undo.held(nullptr);
                tt_UiaNodeRelease(drop);
                nx_undo.end();
                cur_undo.end();
                return nx;
            }
            if (!cr.pViewCondition) {
                void *drop = cur; cur = nullptr; cur_undo.held(nullptr);
                tt_UiaNodeRelease(drop);
                cur_undo.end();
                return nullptr;
            }
            void *p = navigate_one_step(cur, Nav_Parent);
            void *drop = cur;
            cur = p;
            cur_undo.held(cur);
            tt_UiaNodeRelease(drop);
            if (!cur || eval_condition(cur, cr.pViewCondition, 0)) {
                if (cur) { void *d = cur; cur = nullptr; cur_undo.held(nullptr); tt_UiaNodeRelease(d); }
                cur_undo.end();
                return nullptr;
            }
        }
        if (cur) { void *d = cur; cur = nullptr; cur_undo.held(nullptr); tt_UiaNodeRelease(d); }
        cur_undo.end();
        return nullptr;
    };

    dfs(dfs, huianode, 0, true);
    /* Windows UiaFind quirk: if the starting fragment has no runtime ID,
     * UiaFind cannot detect the subtree boundary and walks NextSibling at depth 0
     * (including across out-of-view ancestors in the view tree). */
    if (!fs->oom && !(fp.FindFirst && !fs->matched.empty()) && !node_has_runtime_id(fs->root)) {
        void *sib = find_next_sibling_in_view(huianode);
        tt::UnwindUndo sib_undo(sib, uia_unwind_node_release);
        while (sib && !fs->oom) {
            FindKey sk = find_key(sib);
            if ((sk.prov || sk.hwnd) && fs->seen.count(sk)) {
                void *drop = sib; sib = nullptr; sib_undo.held(nullptr);
                tt_UiaNodeRelease(drop);
                break;
            }
            dfs(dfs, sib, -1, false);
            if (fs->oom || (fp.FindFirst && !fs->matched.empty())) {
                void *drop = sib; sib = nullptr; sib_undo.held(nullptr);
                tt_UiaNodeRelease(drop);
                break;
            }
            void *next = find_next_sibling_in_view(sib);
            void *drop = sib;
            sib = next;
            sib_undo.held(sib);
            tt_UiaNodeRelease(drop);
        }
        if (sib) { void *drop = sib; sib = nullptr; sib_undo.held(nullptr); tt_UiaNodeRelease(drop); }
        sib_undo.end();
    }
    if (fs->root) { UiaNode *r = fs->root; fs->root = nullptr; r->Release(); }

    if (fs->oom) { fs_undo.end(); uia_cleanup_find(fs); return E_OUTOFMEMORY; }
    if (fs->matched.empty()) { fs_undo.end(); uia_cleanup_find(fs); return S_OK; }

    if (fs->matched.size() > UINT32_MAX || fs->props.size() >= UINT32_MAX) {
        fs_undo.end();
        uia_cleanup_find(fs);
        return E_OUTOFMEMORY;
    }
    const ULONG n = (ULONG)fs->matched.size();
    SAFEARRAYBOUND b2[2];
    b2[0].cElements = n;
    b2[0].lLbound = 0;
    b2[1].cElements = (ULONG)(1 + fs->props.size());
    b2[1].lLbound = 0;

    fs->req_sa = sa_create(VT_VARIANT, 2, b2);
    fs->off_sa = sa_create_vec(VT_I4, 0, n);
    fs->ts_sa  = sa_create_vec(VT_BSTR, 0, n);
    if (!fs->req_sa || !fs->off_sa || !fs->ts_sa) {
        fs_undo.end();
        uia_cleanup_find(fs);
        return E_OUTOFMEMORY;
    }

    HRESULT hr = S_OK;
    for (ULONG r = 0; r < n && hr == S_OK; ++r) {
        LONG off = (LONG)r;
        LONG ridx = (LONG)r;
        hr = sa_put_elem(fs->off_sa, &ridx, &off);
        if (hr < 0) break;
        BSTR ts = bstr_lit(u"P)");
        if (!ts) { hr = E_OUTOFMEMORY; break; }
        hr = sa_put_elem(fs->ts_sa, &ridx, ts);
        tt_SysFreeString(ts);
        if (hr < 0) break;

        VARIANT nv = {};
        nv.vt = VT_UNKNOWN;
        nv.punkVal = static_cast<tt::IUnknown *>(fs->matched[r]);
        LONG idx[2] = { (LONG)r, 0 };
        hr = sa_put_elem(fs->req_sa, idx, &nv);
        for (size_t c = 0; c < fs->props.size() && hr == S_OK; ++c) {
            tt_VariantInit(&fs->cur_var);
            tt_UiaGetPropertyValue(fs->matched[r], fs->props[c], &fs->cur_var);
            fs->has_var = true;
            idx[0] = (LONG)r;
            idx[1] = (LONG)(1 + c);
            hr = sa_put_elem(fs->req_sa, idx, &fs->cur_var);
            fs->has_var = false;
            tt_VariantClear(&fs->cur_var);
        }
    }

    /* Release matched nodes while fs_undo still guards req_sa/off_sa/ts_sa against guest Release() SEH. */
    while (!fs->matched.empty()) {
        void *m = fs->matched.back();
        fs->matched.pop_back();
        tt_UiaNodeRelease(m);
    }

    if (hr >= 0) {
        if (!tt_mem_writable(out_req, sizeof *out_req) ||
            !tt_mem_writable(out_offsets, sizeof *out_offsets) ||
            !tt_mem_writable(out_tree_structs, sizeof *out_tree_structs)) {
            hr = E_POINTER;
        } else {
            SAFEARRAY *req_sa = fs->req_sa;
            SAFEARRAY *off_sa = fs->off_sa;
            SAFEARRAY *ts_sa  = fs->ts_sa;
            if (!uia_poke(out_req, req_sa) || !uia_poke(out_offsets, off_sa) || !uia_poke(out_tree_structs, ts_sa)) {
                SAFEARRAY *zp = nullptr;
                uia_poke(out_req, zp);
                uia_poke(out_offsets, zp);
                uia_poke(out_tree_structs, zp);
                hr = E_POINTER;
            } else {
                fs->req_sa = nullptr;
                fs->off_sa = nullptr;
                fs->ts_sa  = nullptr;
            }
        }
    }
    fs_undo.end();
    uia_cleanup_find(fs);
    return hr;
}

static WINAPI HRESULT tt_UiaNodeFromFocus(UiaCacheRequest_ *cache_req, SAFEARRAY **out_req, BSTR *tree_struct)
{
    if (!cache_req || !out_req || !tree_struct ||
        !tt_mem_readable(cache_req, sizeof *cache_req) ||
        !tt_mem_writable(out_req, sizeof *out_req) || !tt_mem_writable(tree_struct, sizeof *tree_struct))
        return E_INVALIDARG;

    *out_req = nullptr;
    *tree_struct = nullptr;

    if (cache_req->Scope == 0 || (cache_req->Scope & ~0x1F) != 0) {
        tt_set_last_error(0);
        return E_INVALIDARG;
    }

    HWND fh = get_focus_hwnd();
    if (!fh) fh = get_desktop_hwnd();
    if (!fh) {
        *tree_struct = bstr_lit(u"");
        return S_OK;
    }
    void *hn = nullptr;
    HRESULT hr = tt_UiaNodeFromHandle(fh, &hn);
    if (hr < 0 || !hn) return hr < 0 ? hr : E_FAIL;

    hr = tt_UiaGetUpdatedCache(hn, cache_req, Norm_None, nullptr, out_req, tree_struct);
    tt_UiaNodeRelease(hn);
    return hr;
}

static WINAPI HRESULT tt_UiaDisconnectProvider(IRawElementProviderSimple_ *elprov)
{
    if (!tt_probe_com_iface(elprov, 3, true)) return E_INVALIDARG;

    tt::Box<std::vector<ProviderHolder *>, drop_provider_holders> to_release;
    if (!to_release) return E_OUTOFMEMORY;
    UiaLresNode *lres_drop = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    for (size_t b = 0; b < kLresBuckets; ++b) {
        UiaLresNode **pp = &g_lres_buckets[b];
        while (*pp) {
            if ((*pp)->holder && (*pp)->holder->prov == elprov) {
                UiaLresNode *rm = *pp;
                *pp = rm->next;
                rm->next = lres_drop;
                lres_drop = rm;
            } else {
                pp = &(*pp)->next;
            }
        }
    }
    for (UiaNode *n : g_live_nodes) {
        if (n->prov_holder && n->prov_holder->prov == elprov) {
            to_release->push_back(n->prov_holder);
            n->prov_holder = nullptr;
            n->disconnected = true;
        }
        if (n->nc_holder && n->nc_holder->prov == elprov) {
            to_release->push_back(n->nc_holder);
            n->nc_holder = nullptr;
        }
        if (n->hwnd_holder && n->hwnd_holder->prov == elprov) {
            to_release->push_back(n->hwnd_holder);
            n->hwnd_holder = nullptr;
        }
    }
    for (auto &kv : g_events) {
        if (kv.second && kv.second->root_prov_holder && kv.second->root_prov_holder->prov == elprov) {
            to_release->push_back(kv.second->root_prov_holder);
            kv.second->root_prov_holder = nullptr;
        }
    }
    pthread_mutex_unlock(&g_uia_lock);

    lres_release_list(lres_drop);
    drop_provider_holders(to_release.p);
    return S_OK;
}

static WINAPI HRESULT tt_UiaDisconnectAllProviders(void)
{
    tt::Box<std::vector<ProviderHolder *>, drop_provider_holders> to_release;
    if (!to_release) return E_OUTOFMEMORY;
    UiaLresNode *lres_drop = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    for (size_t b = 0; b < kLresBuckets; ++b) {
        UiaLresNode *n = g_lres_buckets[b];
        g_lres_buckets[b] = nullptr;
        while (n) {
            UiaLresNode *nx = n->next;
            n->next = lres_drop;
            lres_drop = n;
            n = nx;
        }
    }
    for (UiaNode *n : g_live_nodes) {
        if (n->prov_holder) { to_release->push_back(n->prov_holder); n->prov_holder = nullptr; }
        if (n->nc_holder) { to_release->push_back(n->nc_holder); n->nc_holder = nullptr; }
        if (n->hwnd_holder) { to_release->push_back(n->hwnd_holder); n->hwnd_holder = nullptr; }
        n->disconnected = true;
    }
    for (auto &kv : g_events) {
        if (kv.second && kv.second->root_prov_holder) {
            to_release->push_back(kv.second->root_prov_holder);
            kv.second->root_prov_holder = nullptr;
        }
    }
    pthread_mutex_unlock(&g_uia_lock);

    lres_release_list(lres_drop);
    drop_provider_holders(to_release.p);
    return S_OK;
}

static WINAPI void tt_UiaRegisterProviderCallback(UiaProviderCallback_ pCallback)
{
    if (pCallback && !tt_code_callable((const void *)pCallback)) return;
    pthread_mutex_lock(&g_uia_lock);
    g_provider_callback = pCallback;
    pthread_mutex_unlock(&g_uia_lock);
}

static WINAPI HRESULT tt_UiaAddEvent(void *huianode, int event_id, UiaEventCallback_ callback, int scope,
                                     int *prop_ids, int prop_ids_count, UiaCacheRequest_ *cache_req, void **huiaevent)
{
    void *nullp = nullptr;
    if (!huiaevent || !tt_mem_writable(huiaevent, sizeof *huiaevent) ||
        !tt_poke_copy(huiaevent, &nullp, sizeof nullp))
        return E_INVALIDARG;
    if (!huianode || !callback || !tt_code_callable((const void *)callback) || !cache_req || !tt_mem_readable(cache_req, sizeof *cache_req))
        return E_INVALIDARG;
    size_t pbytes = 0;
    if (prop_ids_count < 0 ||
        (prop_ids_count > 0 && (__builtin_mul_overflow((size_t)prop_ids_count, sizeof(int), &pbytes) || !prop_ids || !tt_mem_readable(prop_ids, pbytes))))
        return E_INVALIDARG;

    UiaCacheRequest_ cr = {};
    if (!tt_peek_copy(&cr, cache_req, sizeof cr))
        return E_INVALIDARG;
    size_t cbytes = 0;
    bool copy_cache_props = cr.cProperties > 0 && cr.pProperties &&
        !__builtin_mul_overflow((size_t)cr.cProperties, sizeof(int), &cbytes) &&
        tt_mem_readable(cr.pProperties, cbytes);
    size_t total_bytes = 0;
    const size_t max_ints = std::vector<int>().max_size();
    if ((prop_ids_count > 0 && (size_t)prop_ids_count > max_ints) ||
        (copy_cache_props && (size_t)cr.cProperties > max_ints) ||
        __builtin_add_overflow(pbytes, copy_cache_props ? cbytes : 0, &total_bytes) ||
        (total_bytes > 0 && !tt::try_alloc_probe(total_bytes)))
        return E_OUTOFMEMORY;

    UiaNode *node = acquire_node(huianode);
    if (!node) return E_INVALIDARG;
    tt::UnwindUndo node_undo(node, [](void *x) { static_cast<UiaNode *>(x)->Release(); });

    UiaEventSub *sub = new (std::nothrow) UiaEventSub();
    if (!sub) { node_undo.end(); node->Release(); return E_OUTOFMEMORY; }
    tt::UnwindUndo sub_undo(sub, [](void *x) { static_cast<UiaEventSub *>(x)->release(); });
    sub->event_id = event_id;
    sub->scope = scope;
    sub->c_callback = callback;
    if (prop_ids_count > 0) {
        sub->prop_ids.resize((size_t)prop_ids_count);
        if (!tt_peek_copy(sub->prop_ids.data(), prop_ids, pbytes)) { sub_undo.end(); sub->release(); node_undo.end(); node->Release(); return E_INVALIDARG; }
    }
    if (copy_cache_props) {
        if (prop_ids_count > 0 && !tt::try_alloc_probe(cbytes)) { sub_undo.end(); sub->release(); node_undo.end(); node->Release(); return E_OUTOFMEMORY; }
        sub->cache_props.resize((size_t)cr.cProperties);
        if (!tt_peek_copy(sub->cache_props.data(), cr.pProperties, cbytes)) sub->cache_props.clear();
    }
    IRawElementProviderSimple_ *p = nullptr;
    bool disc = false;
    snapshot_node_provider(node, &p, &sub->root_hwnd, &disc);
    if (p) {
        tt::UnwindUndo p_undo(p, uia_unwind_release);
        if (query_provider_runtime_id(p, sub->root_rt_id))
            sub->root_prov_holder = ProviderHolder::create(p);
        p_undo.end();
        tt::com_release_safe(p);
        if (!sub->root_prov_holder) {
            sub_undo.end();
            sub->release();
            node_undo.end();
            node->Release();
            return E_OUTOFMEMORY;
        }
    }
    node_undo.end();
    node->Release();

    uintptr_t h = 0;
    pthread_mutex_lock(&g_uia_lock);
    if (!tt::try_hash_insert_probe(g_events)) {
        pthread_mutex_unlock(&g_uia_lock);
        sub_undo.end();
        sub->release();
        return E_OUTOFMEMORY;
    }
    for (;;) {
        h = g_next_event_handle++;
        if (g_next_event_handle < 0x2001u) g_next_event_handle = 0x2001u;
        if (g_events.find(h) == g_events.end()) {
            sub->handle = h;
            sub->add_ref();
            g_events[h] = sub;
            __atomic_add_fetch(&g_event_listener_count, 1, __ATOMIC_ACQ_REL);
            break;
        }
    }
    pthread_mutex_unlock(&g_uia_lock);
    sub_undo.end();

    void *out_h = (void *)h;
    if (!tt_poke_copy(huiaevent, &out_h, sizeof out_h)) {
        UiaEventSub *owned = nullptr;
        pthread_mutex_lock(&g_uia_lock);
        auto it = g_events.find(h);
        if (it != g_events.end() && it->second == sub) {
            owned = it->second;
            g_events.erase(it);
            __atomic_sub_fetch(&g_event_listener_count, 1, __ATOMIC_ACQ_REL);
        }
        pthread_mutex_unlock(&g_uia_lock);
        if (owned) owned->release();
        sub->release();
        return E_INVALIDARG;
    }
    sub->release();
    return S_OK;
}

static WINAPI HRESULT tt_UiaRemoveEvent(void *huiaevent)
{
    if (!huiaevent) return E_INVALIDARG;
    uintptr_t key = (uintptr_t)huiaevent;

    UiaEventSub *sub = nullptr;
    pthread_mutex_lock(&g_uia_lock);
    auto it = g_events.find(key);
    if (it != g_events.end()) {
        sub = it->second;
        g_events.erase(it);
        __atomic_sub_fetch(&g_event_listener_count, 1, __ATOMIC_ACQ_REL);
    }
    pthread_mutex_unlock(&g_uia_lock);

    if (!sub) return E_INVALIDARG;
    sub->release();
    return S_OK;
}

static WINAPI HRESULT tt_UiaEventAddWindow(void *huiaevent, HWND hwnd)
{
    if (!huiaevent || !hwnd) return E_INVALIDARG;
    if (!is_valid_hwnd(hwnd)) return (HRESULT)0x80040201u /* UIA_E_ELEMENTNOTAVAILABLE */;
    uintptr_t key = (uintptr_t)huiaevent;

    HRESULT hr = E_INVALIDARG;
    pthread_mutex_lock(&g_uia_lock);
    auto it = g_events.find(key);
    if (it != g_events.end()) {
        auto &w = it->second->windows;
        if (std::find(w.begin(), w.end(), hwnd) == w.end()) {
            if (!tt::try_vec_grow(w, w.size() + 1)) {
                hr = E_OUTOFMEMORY;
            } else {
                w.push_back(hwnd);
                hr = S_OK;
            }
        } else {
            hr = S_OK;
        }
    }
    pthread_mutex_unlock(&g_uia_lock);
    return hr;
}

static WINAPI HRESULT tt_UiaEventRemoveWindow(void *huiaevent, HWND hwnd)
{
    if (!huiaevent || !hwnd) return E_INVALIDARG;
    uintptr_t key = (uintptr_t)huiaevent;

    HRESULT hr = E_INVALIDARG;
    pthread_mutex_lock(&g_uia_lock);
    auto it = g_events.find(key);
    if (it != g_events.end()) {
        auto &w = it->second->windows;
        w.erase(std::remove(w.begin(), w.end(), hwnd), w.end());
        hr = S_OK;
    }
    pthread_mutex_unlock(&g_uia_lock);
    return hr;
}

static WINAPI HRESULT tt_UiaRaiseAutomationEvent(IRawElementProviderSimple_ *provider, int id)
{
    if (!tt_probe_com_iface(provider, 7, true)) return E_INVALIDARG;
    UiaEventArgs_ args = { EvArgs_Simple, id };
    dispatch_uia_event(provider, id, 0, &args, nullptr, 0, nullptr, 0);
    return S_OK;
}

static WINAPI HRESULT tt_UiaRaiseAutomationPropertyChangedEvent(IRawElementProviderSimple_ *provider, int id,
                                                                VARIANT oldVal, VARIANT newVal)
{
    if (!tt_probe_com_iface(provider, 7, true)) return E_INVALIDARG;
    UiaPropertyChangedEventArgs_ args = {};
    args.Type = EvArgs_PropertyChanged;
    args.EventId = EVT_AutomationPropertyChanged;
    args.PropertyId = id;
    args.OldValue = oldVal;
    args.NewValue = newVal;
    dispatch_uia_event(provider, EVT_AutomationPropertyChanged, id,
                       reinterpret_cast<UiaEventArgs_ *>(&args), &newVal, 0, nullptr, 0);
    return S_OK;
}

static WINAPI HRESULT tt_UiaRaiseStructureChangedEvent(IRawElementProviderSimple_ *provider, int struct_change_type,
                                                       int *runtime_id, int runtime_id_len)
{
    if (!tt_probe_com_iface(provider, 7, true)) return E_INVALIDARG;
    size_t rt_bytes = 0;
    if (struct_change_type < 0 || struct_change_type > 5 || runtime_id_len < 0) return E_INVALIDARG;
    if (runtime_id_len > 0 && (__builtin_mul_overflow((size_t)runtime_id_len, sizeof(int), &rt_bytes) ||
                               !runtime_id || !tt_mem_readable(runtime_id, rt_bytes)))
        return E_INVALIDARG;

    UiaStructureChangedEventArgs_ args = {};
    args.Type = EvArgs_StructureChanged;
    args.EventId = EVT_StructureChanged;
    args.StructureChangeType = struct_change_type;
    args.pRuntimeId = runtime_id;
    args.cRuntimeIdLen = runtime_id_len;
    dispatch_uia_event(provider, EVT_StructureChanged, 0,
                       reinterpret_cast<UiaEventArgs_ *>(&args), nullptr,
                       struct_change_type, runtime_id, runtime_id_len);
    return S_OK;
}

static WINAPI HRESULT tt_UiaRaiseAsyncContentLoadedEvent(IRawElementProviderSimple_ *provider,
                                                         int async_content_loaded_state, double percent_complete)
{
    if (!tt_probe_com_iface(provider, 7, true)) return E_INVALIDARG;
    if (async_content_loaded_state < 0 || async_content_loaded_state > 2 || !isfinite(percent_complete))
        return E_INVALIDARG;

    UiaAsyncContentLoadedEventArgs_ args = {};
    args.Type = EvArgs_AsyncContentLoaded;
    args.EventId = EVT_AsyncContentLoaded;
    args.AsyncContentLoadedState = async_content_loaded_state;
    args.percentComplete = percent_complete;
    dispatch_uia_event(provider, EVT_AsyncContentLoaded, 0,
                       reinterpret_cast<UiaEventArgs_ *>(&args), nullptr, 0, nullptr, 0);
    return S_OK;
}

static WINAPI HRESULT tt_UiaRaiseTextEditTextChangedEvent(IRawElementProviderSimple_ *provider,
                                                          int text_edit_change_type, SAFEARRAY *changed_data)
{
    if (!tt_probe_com_iface(provider, 7, true)) return E_INVALIDARG;
    if (text_edit_change_type < 0 || text_edit_change_type > 4) return E_INVALIDARG;

    UiaTextEditTextChangedEventArgs_ args = {};
    args.Type = EvArgs_TextEditTextChanged;
    args.EventId = EVT_TextEdit_TextChanged;
    args.TextEditChangeType = text_edit_change_type;
    args.pTextChange = changed_data;
    UiaDispatchExtra ex = {};
    ex.kind = EvArgs_TextEditTextChanged;
    ex.te_change_type = text_edit_change_type;
    ex.te_text_change = changed_data;
    dispatch_uia_event(provider, EVT_TextEdit_TextChanged, 0,
                       reinterpret_cast<UiaEventArgs_ *>(&args), nullptr, 0, nullptr, 0, nullptr, &ex);
    return S_OK;
}

static WINAPI HRESULT tt_UiaRaiseNotificationEvent(IRawElementProviderSimple_ *provider, int notification_kind,
                                                   int notification_processing, BSTR display_str, BSTR activity_id)
{
    if (!provider) return E_INVALIDARG;
    if (__atomic_load_n(&g_event_listener_count, __ATOMIC_ACQUIRE) == 0) return S_OK;
    if (!tt_probe_com_iface(provider, 7, true)) return E_INVALIDARG;
    if (notification_kind < 0 || notification_kind > 4 || notification_processing < 0 || notification_processing > 4)
        return E_INVALIDARG;

    UiaNotificationEventArgs_ args = {};
    args.Type = EvArgs_Notification;
    args.EventId = EVT_Notification;
    args.NotificationKind = notification_kind;
    args.NotificationProcessing = notification_processing;
    args.DisplayString = display_str;
    args.ActivityId = activity_id;
    UiaDispatchExtra ex = {};
    ex.kind = EvArgs_Notification;
    ex.notif_kind = notification_kind;
    ex.notif_proc = notification_processing;
    ex.notif_disp = display_str;
    ex.notif_act = activity_id;
    dispatch_uia_event(provider, EVT_Notification, 0,
                       reinterpret_cast<UiaEventArgs_ *>(&args), nullptr, 0, nullptr, 0, nullptr, &ex);
    return S_OK;
}

static WINAPI HRESULT tt_UiaRaiseChangesEvent(IRawElementProviderSimple_ *provider, int event_id_count,
                                              UiaChangeInfo_ *uia_changes)
{
    if (!provider || event_id_count <= 0) return E_INVALIDARG;
    if (__atomic_load_n(&g_event_listener_count, __ATOMIC_ACQUIRE) == 0) return S_OK;
    if (!tt_probe_com_iface(provider, 7, true)) return E_INVALIDARG;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)event_id_count, sizeof(UiaChangeInfo_), &bytes) ||
        !uia_changes || !tt_mem_readable(uia_changes, bytes))
        return E_INVALIDARG;

    UiaChangesEventArgs_ args = {};
    args.Type = EvArgs_Changes;
    args.EventId = EVT_Changes;
    args.EventIdCount = event_id_count;
    args.pUiaChanges = uia_changes;
    UiaDispatchExtra ex = {};
    ex.kind = EvArgs_Changes;
    ex.chg_ptr = uia_changes;
    ex.chg_count = event_id_count;
    dispatch_uia_event(provider, EVT_Changes, 0,
                       reinterpret_cast<UiaEventArgs_ *>(&args), nullptr, 0, nullptr, 0, nullptr, &ex);
    return S_OK;
}

static WINAPI HRESULT tt_uia_DllCanUnloadNow(void) { return S_FALSE; }
static WINAPI HRESULT tt_uia_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_uia_DllUnregisterServer(void) { return S_OK; }

/* COM-backed HUIAPATTERNOBJECT / HUIATEXTRANGE (named namespace per Check 10) */
namespace tt_uia {

class UiaPatternObj;
class UiaTextRangeObj;

} /* namespace tt_uia */

namespace {
std::unordered_set<tt_uia::UiaPatternObj *> g_live_patterns;
std::unordered_set<tt_uia::UiaTextRangeObj *> g_live_textranges;
} /* anonymous namespace */

namespace tt_uia {

class UiaPatternObj final : public tt::IUnknown {
public:
    LONG refs_ = 1;
    int pattern_id = 0;
    IUnknown *provider = nullptr;

    UiaPatternObj(int pid, IUnknown *p) : pattern_id(pid), provider(p) {}
    static UiaPatternObj *create(int pid, IUnknown *p)
    {
        auto *obj = new (std::nothrow) UiaPatternObj(pid, p);
        if (!obj) return nullptr;
        pthread_mutex_lock(&g_uia_lock);
        if (!tt::try_hash_insert_probe(g_live_patterns)) {
            pthread_mutex_unlock(&g_uia_lock);
            delete obj;
            return nullptr;
        }
        g_live_patterns.insert(obj);
        pthread_mutex_unlock(&g_uia_lock);
        return obj;
    }
    ~UiaPatternObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<UiaPatternObj *>(p);
        if (!self || tt_unwind_ending) return;
        IUnknown *old = self->provider;
        self->provider = nullptr;
        delete self;
        if (old) tt::com_release_safe(old);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown) { AddRef(); *out = static_cast<tt::IUnknown *>(this); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        pthread_mutex_lock(&g_uia_lock);
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) g_live_patterns.erase(this);
        pthread_mutex_unlock(&g_uia_lock);
        if (r == 0) destroy(this);
        return (ULONG)r;
    }
};

class UiaTextRangeObj final : public tt::IUnknown {
public:
    LONG refs_ = 1;
    IUnknown *provider = nullptr;

    explicit UiaTextRangeObj(IUnknown *p) : provider(p) {}
    static UiaTextRangeObj *create(IUnknown *p)
    {
        auto *obj = new (std::nothrow) UiaTextRangeObj(p);
        if (!obj) return nullptr;
        pthread_mutex_lock(&g_uia_lock);
        if (!tt::try_hash_insert_probe(g_live_textranges)) {
            pthread_mutex_unlock(&g_uia_lock);
            delete obj;
            return nullptr;
        }
        g_live_textranges.insert(obj);
        pthread_mutex_unlock(&g_uia_lock);
        return obj;
    }
    ~UiaTextRangeObj() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<UiaTextRangeObj *>(p);
        if (!self || tt_unwind_ending) return;
        IUnknown *old = self->provider;
        self->provider = nullptr;
        delete self;
        if (old) tt::com_release_safe(old);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) { *out = nullptr; return E_POINTER; }
        if (*piid == IID_IUnknown) { AddRef(); *out = static_cast<tt::IUnknown *>(this); return S_OK; }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        pthread_mutex_lock(&g_uia_lock);
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) g_live_textranges.erase(this);
        pthread_mutex_unlock(&g_uia_lock);
        if (r == 0) destroy(this);
        return (ULONG)r;
    }
};

} /* namespace tt_uia */

namespace {

UiaPatternObj *acquire_pattern(void *hobj)
{
    if (!hobj) return nullptr;
    auto *p = static_cast<UiaPatternObj *>(hobj);
    pthread_mutex_lock(&g_uia_lock);
    bool ok = g_live_patterns.find(p) != g_live_patterns.end();
    if (ok) __atomic_add_fetch(&p->refs_, 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&g_uia_lock);
    return ok ? p : nullptr;
}
void release_pattern(UiaPatternObj *p)
{
    if (p) p->Release();
}
UiaTextRangeObj *acquire_textrange(void *hobj)
{
    if (!hobj) return nullptr;
    auto *r = static_cast<UiaTextRangeObj *>(hobj);
    pthread_mutex_lock(&g_uia_lock);
    bool ok = g_live_textranges.find(r) != g_live_textranges.end();
    if (ok) __atomic_add_fetch(&r->refs_, 1, __ATOMIC_ACQ_REL);
    pthread_mutex_unlock(&g_uia_lock);
    return ok ? r : nullptr;
}
void release_textrange(UiaTextRangeObj *r)
{
    if (r) r->Release();
}
} /* anonymous namespace */

static WINAPI BOOL tt_UiaGetErrorDescription(BSTR *pDescription)
{
    if (!pDescription || !tt_mem_writable(pDescription, sizeof(*pDescription))) return FALSE;
    *pDescription = nullptr;
    return FALSE;
}

static WINAPI BOOL tt_UiaPatternRelease(void *hobj);

static WINAPI HRESULT tt_UiaGetPatternProvider(void *huianode, int pattern_id, void **phobj)
{
    if (!phobj || !tt_mem_writable(phobj, sizeof(*phobj))) return E_INVALIDARG;
    *phobj = nullptr;
    UiaNode *node = acquire_node(huianode);
    if (!node) return E_INVALIDARG;
    IRawElementProviderSimple_ *prov = nullptr;
    HWND hwnd = nullptr;
    bool disc = false;
    snapshot_node_provider(node, &prov, &hwnd, &disc);
    node->Release();
    (void)hwnd;
    if (disc) {
        tt::com_release_safe(prov);
        return UIA_E_ELEMENTNOTAVAILABLE_;
    }
    IUnknown *pat_unk = nullptr;
    HRESULT hr = S_OK;
    if (prov) {
        tt::UnwindUndo prov_u(prov, uia_unwind_release);
        if (tt_probe_com_slots(prov, {4})) { tt::AppCall app; hr = prov->GetPatternProvider(pattern_id, &pat_unk); }
        else hr = E_FAIL;
        tt::UnwindUndo pat_u((hr >= 0 && pat_unk) ? pat_unk : nullptr, uia_unwind_release);
        prov_u.end();
        tt::com_release_safe(prov);
        pat_u.end();
    }
    if (hr < 0) return hr;
    if (!pat_unk) return S_OK;
    auto *obj = UiaPatternObj::create(pattern_id, pat_unk);
    if (!obj) { tt::com_release_safe(pat_unk); return E_OUTOFMEMORY; }
    void *h = static_cast<void *>(obj);
    if (!uia_poke(phobj, h)) { tt_UiaPatternRelease(h); return E_POINTER; }
    return S_OK;
}

static WINAPI BOOL tt_UiaPatternRelease(void *hobj)
{
    if (!hobj) return FALSE;
    auto *p = static_cast<UiaPatternObj *>(hobj);
    IUnknown *prov = nullptr;
    bool found = false, destroy = false;
    pthread_mutex_lock(&g_uia_lock);
    if (g_live_patterns.find(p) != g_live_patterns.end()) {
        found = true;
        if (__atomic_sub_fetch(&p->refs_, 1, __ATOMIC_ACQ_REL) == 0) {
            g_live_patterns.erase(p);
            prov = p->provider;
            p->provider = nullptr;
            destroy = true;
        }
    }
    pthread_mutex_unlock(&g_uia_lock);
    if (!found) return FALSE;
    if (destroy) {
        delete p;
        tt::com_release_safe(prov);
    }
    return TRUE;
}

static WINAPI BOOL tt_UiaTextRangeRelease(void *hobj)
{
    if (!hobj) return FALSE;
    auto *r = static_cast<UiaTextRangeObj *>(hobj);
    IUnknown *prov = nullptr;
    bool found = false, destroy = false;
    pthread_mutex_lock(&g_uia_lock);
    if (g_live_textranges.find(r) != g_live_textranges.end()) {
        found = true;
        if (__atomic_sub_fetch(&r->refs_, 1, __ATOMIC_ACQ_REL) == 0) {
            g_live_textranges.erase(r);
            prov = r->provider;
            r->provider = nullptr;
            destroy = true;
        }
    }
    pthread_mutex_unlock(&g_uia_lock);
    if (!found) return FALSE;
    if (destroy) {
        delete r;
        tt::com_release_safe(prov);
    }
    return TRUE;
}

static WINAPI HRESULT tt_UiaHPatternObjectFromVariant(VARIANT *in_val, void **hobj)
{
    if (!in_val || !hobj || !tt_mem_readable(in_val, sizeof(*in_val)) || !tt_mem_writable(hobj, sizeof(*hobj)))
        return E_INVALIDARG;
    *hobj = nullptr;
    VARIANT v = {};
    memcpy(&v, in_val, sizeof(v));
    constexpr VARTYPE ptr_vt = TT_64 ? VT_I8 : VT_I4;
    if (v.vt != VT_UNKNOWN && v.vt != ptr_vt) return E_INVALIDARG;
    void *raw = (v.vt == VT_UNKNOWN) ? (void *)v.punkVal
                                     : (TT_64 ? (void *)(intptr_t)v.llVal : (void *)(intptr_t)v.lVal);
    if (!raw) return S_OK;
    UiaPatternObj *p = acquire_pattern(raw);
    if (!p) return E_INVALIDARG;
    *hobj = static_cast<void *>(p);
    return S_OK;
}

static WINAPI HRESULT tt_UiaHTextRangeFromVariant(VARIANT *in_val, void **hobj)
{
    if (!in_val || !hobj || !tt_mem_readable(in_val, sizeof(*in_val)) || !tt_mem_writable(hobj, sizeof(*hobj)))
        return E_INVALIDARG;
    *hobj = nullptr;
    VARIANT v = {};
    memcpy(&v, in_val, sizeof(v));
    constexpr VARTYPE ptr_vt = TT_64 ? VT_I8 : VT_I4;
    if (v.vt != VT_UNKNOWN && v.vt != ptr_vt) return E_INVALIDARG;
    void *raw = (v.vt == VT_UNKNOWN) ? (void *)v.punkVal
                                     : (TT_64 ? (void *)(intptr_t)v.llVal : (void *)(intptr_t)v.lVal);
    if (!raw) return S_OK;
    UiaTextRangeObj *r = acquire_textrange(raw);
    if (!r) return E_INVALIDARG;
    *hobj = static_cast<void *>(r);
    return S_OK;
}

static WINAPI HRESULT tt_UiaSetFocus(void *huianode)
{
    UiaNode *node = acquire_node(huianode);
    if (!node) return E_INVALIDARG;
    IRawElementProviderSimple_ *prov = nullptr;
    HWND hwnd = nullptr;
    bool disc = false;
    snapshot_node_provider(node, &prov, &hwnd, &disc);
    node->Release();
    if (disc) {
        tt::com_release_safe(prov);
        return UIA_E_ELEMENTNOTAVAILABLE_;
    }
    HRESULT hr = S_OK;
    if (prov) {
        tt::UnwindUndo prov_undo(prov, uia_unwind_release);
        if (tt_probe_com_slots(prov, {0})) {
            IRawElementProviderFragment_ *frag = nullptr;
            HRESULT qhr = uia_qi_local(prov, IID_IRawElementProviderFragment_, &frag);
            if (qhr == S_OK && frag) {
                tt::UnwindUndo frag_undo(frag, uia_unwind_release);
                if (tt_probe_com_slots(frag, {7})) { tt::AppCall app; hr = frag->SetFocus(); }
                else hr = E_FAIL;
                frag_undo.end();
                tt::com_release_safe(frag);
            }
        }
        prov_undo.end();
        tt::com_release_safe(prov);
    }
    if (hwnd && is_valid_hwnd(hwnd)) {
        typedef HWND (WINAPI *sf_t)(HWND);
        static void *s_;
        auto sf = (sf_t)tt_cached_builtin(&s_, "user32", "SetFocus");
        if (sf) sf(hwnd);
    }
    return hr;
}

static WINAPI HRESULT tt_UiaNodeFromPoint(double x, double y, UiaCacheRequest_ *cache_req,
                                          SAFEARRAY **out_req, BSTR *tree_struct)
{
    if (out_req && tt_mem_writable(out_req, sizeof(*out_req))) *out_req = nullptr;
    if (tree_struct && tt_mem_writable(tree_struct, sizeof(*tree_struct))) *tree_struct = nullptr;
    if (!isfinite(x) || !isfinite(y) ||
        !cache_req || !out_req || !tree_struct ||
        !tt_mem_readable(cache_req, sizeof(*cache_req)) ||
        !tt_mem_writable(out_req, sizeof(*out_req)) ||
        !tt_mem_writable(tree_struct, sizeof(*tree_struct)))
        return E_INVALIDARG;
    typedef HWND (WINAPI *wfp_t)(POINT);
    static void *s_;
    auto wfp = (wfp_t)tt_cached_builtin(&s_, "user32", "WindowFromPoint");
    POINT pt = { clamp_coord_long(x), clamp_coord_long(y) };
    HWND hwnd = wfp ? wfp(pt) : nullptr;
    if (!hwnd) hwnd = get_desktop_hwnd();
    if (!hwnd) return UIA_E_ELEMENTNOTAVAILABLE_;
    void *hn = nullptr;
    HRESULT hr = tt_UiaNodeFromHandle(hwnd, &hn);
    if (hr < 0 || !hn) return hr < 0 ? hr : UIA_E_ELEMENTNOTAVAILABLE_;
    hr = tt_UiaGetUpdatedCache(hn, cache_req, Norm_None, nullptr, out_req, tree_struct);
    tt_UiaNodeRelease(hn);
    return hr;
}

namespace tt_uia {

static LONG ct_to_msaa_role(int ct)
{
    switch (ct) {
    case CT_Button:      return 43; /* ROLE_SYSTEM_PUSHBUTTON */
    case CT_CheckBox:    return 44; /* ROLE_SYSTEM_CHECKBUTTON */
    case CT_ComboBox:    return 46; /* ROLE_SYSTEM_COMBOBOX */
    case CT_Edit:        return 42; /* ROLE_SYSTEM_TEXT */
    case CT_Hyperlink:   return 30; /* ROLE_SYSTEM_LINK */
    case CT_Image:       return 40; /* ROLE_SYSTEM_GRAPHIC */
    case CT_ListItem:    return 34; /* ROLE_SYSTEM_LISTITEM */
    case CT_List:        return 33; /* ROLE_SYSTEM_LIST */
    case CT_Menu:        return 11; /* ROLE_SYSTEM_MENUPOPUP */
    case CT_MenuBar:     return 2;  /* ROLE_SYSTEM_MENUBAR */
    case CT_MenuItem:    return 12; /* ROLE_SYSTEM_MENUITEM */
    case CT_ProgressBar: return 48; /* ROLE_SYSTEM_PROGRESSBAR */
    case CT_RadioButton: return 45; /* ROLE_SYSTEM_RADIOBUTTON */
    case CT_ScrollBar:   return 3;  /* ROLE_SYSTEM_SCROLLBAR */
    case CT_Slider:      return 51; /* ROLE_SYSTEM_SLIDER */
    case CT_StatusBar:   return 23; /* ROLE_SYSTEM_STATUSBAR */
    case CT_Tab:         return 60; /* ROLE_SYSTEM_PAGETABLIST */
    case CT_TabItem:     return 37; /* ROLE_SYSTEM_PAGETAB */
    case CT_Text:        return 41; /* ROLE_SYSTEM_STATICTEXT */
    case CT_ToolBar:     return 22; /* ROLE_SYSTEM_TOOLBAR */
    case CT_ToolTip:     return 13; /* ROLE_SYSTEM_TOOLTIP */
    case CT_Tree:        return 35; /* ROLE_SYSTEM_OUTLINE */
    case CT_TreeItem:    return 36; /* ROLE_SYSTEM_OUTLINEITEM */
    case CT_Group:       return 20; /* ROLE_SYSTEM_GROUPING */
    case CT_Document:    return 15; /* ROLE_SYSTEM_DOCUMENT */
    case CT_Window:      return 9;  /* ROLE_SYSTEM_WINDOW */
    case CT_Pane:        return 16; /* ROLE_SYSTEM_PANE */
    case CT_TitleBar:    return 1;  /* ROLE_SYSTEM_TITLEBAR */
    default:             return 10; /* ROLE_SYSTEM_CLIENT */
    }
}

static bool uia_provider_has_host_or_root(IRawElementProviderSimple_ *prov)
{
    if (!prov) return false;
    if (tt_probe_com_slots(prov, {6})) {
        IRawElementProviderSimple_ *host = nullptr;
        HRESULT hr = E_FAIL;
        { tt::AppCall app; hr = prov->get_HostRawElementProvider(&host); }
        if (host) {
            tt::com_release_safe(host);
            if (hr == S_OK) return true;
        }
    }
    IRawElementProviderFragment_ *frag = nullptr;
    if (uia_qi_local(prov, IID_IRawElementProviderFragment_, &frag) == S_OK && frag) {
        tt::UnwindUndo f_u(frag, uia_unwind_release);
        IRawElementProviderFragmentRoot_ *root = nullptr;
        HRESULT hr = E_FAIL;
        if (tt_probe_com_slots(frag, {8})) { tt::AppCall app; hr = frag->get_FragmentRoot(&root); }
        bool has_root = (hr == S_OK && root != nullptr);
        if (root) tt::com_release_safe(root);
        f_u.end();
        tt::com_release_safe(frag);
        if (has_root) return true;
    }
    return false;
}

class UiaProviderIAccessible final : public IAccessible_uia_ {
    LONG refs_ = 1;
    IRawElementProviderSimple_ *prov_ = nullptr;
    bool attached_ = false;

    static bool is_self_child(const VARIANT &v)
    {
        return v.vt == VT_EMPTY || (v.vt == VT_I4 && v.lVal == 0);
    }
    HRESULT get_prop(int prop_id, VARIANT *out)
    {
        tt_VariantInit(out);
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        if (!prov_ || !tt_probe_com_slots(prov_, {5})) return E_FAIL;
        tt::AppCall app;
        return prov_->GetPropertyValue(prop_id, out);
    }
    HRESULT get_bstr_prop(int prop_id, int fallback_id, BSTR *out)
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
        *out = nullptr;
        UiaSelfPin<UiaProviderIAccessible> self_pin(this);
        VARIANT v;
        HRESULT hr = get_prop(prop_id, &v);
        if (hr == S_OK && v.vt == VT_BSTR) {
            if (!uia_poke(out, v.bstrVal)) { tt_VariantClear(&v); return E_INVALIDARG; }
            return S_OK;
        }
        tt_VariantClear(&v);
        if (fallback_id) {
            hr = get_prop(fallback_id, &v);
            if (hr == S_OK && v.vt == VT_BSTR) {
                if (!uia_poke(out, v.bstrVal)) { tt_VariantClear(&v); return E_INVALIDARG; }
                return S_OK;
            }
            tt_VariantClear(&v);
        }
        return S_FALSE;
    }

public:
    explicit UiaProviderIAccessible(IRawElementProviderSimple_ *p, bool attached = true) : prov_(nullptr), attached_(attached)
    {
        if (p) {
            tt::UnwindUndo self_u(this, [](void *q) { delete static_cast<UiaProviderIAccessible *>(q); });
            if (tt::com_addref_safe(p)) prov_ = p;
            self_u.end();
        }
    }
    ~UiaProviderIAccessible() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<UiaProviderIAccessible *>(p);
        if (!self || tt_unwind_ending) return;
        IRawElementProviderSimple_ *pr = self->prov_;
        self->prov_ = nullptr;
        delete self;
        if (pr) tt::com_release_safe(pr);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        static constexpr GUID kIidIDispatch = { 0x00020400, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (*piid == IID_IUnknown || *piid == kIidIDispatch || *piid == IID_IAccessible_) {
            AddRef();
            *out = static_cast<IAccessible_uia_ *>(this);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) destroy(this);
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeInfoCount(UINT *pctinfo) override
    {
        if (!pctinfo || !tt_mem_writable(pctinfo, sizeof(*pctinfo))) return E_POINTER;
        *pctinfo = 0;
        return S_OK;
    }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **ppTInfo) override
    {
        if (ppTInfo && tt_mem_writable(ppTInfo, sizeof(*ppTInfo))) *ppTInfo = nullptr;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, LCID, DISPID *) override { return (HRESULT)0x80020006u /* DISP_E_UNKNOWNNAME */; }
    HRESULT WINAPI Invoke(DISPID, const GUID &, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *) override { return (HRESULT)0x80020003u /* DISP_E_MEMBERNOTFOUND */; }

    HRESULT WINAPI get_accParent(IDispatch **ppdispParent) override
    {
        if (!ppdispParent || !tt_mem_writable(ppdispParent, sizeof(*ppdispParent))) return E_INVALIDARG;
        IDispatch *null_disp = nullptr;
        if (!uia_poke(ppdispParent, null_disp)) return E_INVALIDARG;
        IRawElementProviderFragment_ *frag = nullptr;
        if (uia_qi_local(prov_, IID_IRawElementProviderFragment_, &frag) != S_OK || !frag) return S_FALSE;
        tt::UnwindUndo f_u(frag, uia_unwind_release);
        IRawElementProviderFragment_ *pfrag = nullptr;
        HRESULT hr = E_FAIL;
        if (tt_probe_com_slots(frag, {3})) { tt::AppCall app; hr = frag->Navigate(Nav_Parent, &pfrag); }
        tt::UnwindUndo pf_u(pfrag, uia_unwind_release);
        f_u.end();
        tt::com_release_safe(frag);
        if (hr != S_OK || !pfrag) { pf_u.end(); if (pfrag) tt::com_release_safe(pfrag); return S_FALSE; }
        IRawElementProviderSimple_ *psimp = nullptr;
        HRESULT qhr = uia_qi_local(pfrag, IID_IRawElementProviderSimple_, &psimp);
        tt::UnwindUndo ps_u(psimp, uia_unwind_release);
        pf_u.end();
        tt::com_release_safe(pfrag);
        if (qhr != S_OK || !psimp) { ps_u.end(); if (psimp) tt::com_release_safe(psimp); return S_FALSE; }
        bool attached = uia_provider_has_host_or_root(psimp);
        auto *wrap = new (std::nothrow) UiaProviderIAccessible(psimp, attached);
        tt::UnwindUndo wrap_u(static_cast<IUnknown *>(wrap), uia_unwind_release);
        ps_u.end();
        tt::com_release_safe(psimp);
        wrap_u.end();
        if (!wrap) return E_OUTOFMEMORY;
        IDispatch *disp = static_cast<IDispatch *>(wrap);
        if (!uia_poke(ppdispParent, disp)) {
            wrap->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI get_accChildCount(LONG *pcountChildren) override
    {
        if (!pcountChildren || !tt_mem_writable(pcountChildren, sizeof(*pcountChildren))) return E_INVALIDARG;
        LONG zero = 0;
        if (!uia_poke(pcountChildren, zero)) return E_INVALIDARG;
        IRawElementProviderFragment_ *frag = nullptr;
        if (uia_qi_local(prov_, IID_IRawElementProviderFragment_, &frag) != S_OK || !frag) return S_OK;
        tt::UnwindUndo f_u(frag, uia_unwind_release);
        IRawElementProviderFragment_ *cur = nullptr;
        HRESULT nhr = E_FAIL;
        if (tt_probe_com_slots(frag, {3})) { tt::AppCall app; nhr = frag->Navigate(Nav_FirstChild, &cur); }
        tt::UnwindUndo cur_u(cur, uia_unwind_release);
        f_u.end();
        tt::com_release_safe(frag);
        cur_u.end();
        if (nhr != S_OK) { if (cur) tt::com_release_safe(cur); cur = nullptr; }
        tt::Box<std::unordered_set<uintptr_t>> seen;
        if (!seen) { if (cur) tt::com_release_safe(cur); return E_OUTOFMEMORY; }
        LONG cnt = 0;
        while (cur && cnt < 0x7FFFFFFF) {
            if (seen->find((uintptr_t)cur) != seen->end()) { tt::com_release_safe(cur); break; }
            if (!tt::try_hash_insert_probe(*seen)) { tt::com_release_safe(cur); return E_OUTOFMEMORY; }
            seen->insert((uintptr_t)cur);
            cnt++;
            IRawElementProviderFragment_ *next = nullptr;
            HRESULT shr = E_FAIL;
            tt::UnwindUndo c_u(cur, uia_unwind_release);
            if (tt_probe_com_slots(cur, {3})) { tt::AppCall app; shr = cur->Navigate(Nav_NextSibling, &next); }
            tt::UnwindUndo next_u(next, uia_unwind_release);
            c_u.end();
            tt::com_release_safe(cur);
            next_u.end();
            if (shr != S_OK) { if (next) tt::com_release_safe(next); next = nullptr; }
            cur = next;
        }
        return uia_poke(pcountChildren, cnt) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI get_accChild(VARIANT varChild, IDispatch **ppdispChild) override
    {
        if (!ppdispChild || !tt_mem_writable(ppdispChild, sizeof(*ppdispChild))) return E_INVALIDARG;
        IDispatch *null_disp = nullptr;
        if (!uia_poke(ppdispChild, null_disp)) return E_INVALIDARG;
        if (is_self_child(varChild)) {
            IDispatch *self = static_cast<IDispatch *>(this);
            AddRef();
            if (!uia_poke(ppdispChild, self)) { Release(); return E_INVALIDARG; }
            return S_OK;
        }
        if (varChild.vt != VT_I4 || varChild.lVal < 1) return E_INVALIDARG;
        IRawElementProviderFragment_ *frag = nullptr;
        if (uia_qi_local(prov_, IID_IRawElementProviderFragment_, &frag) != S_OK || !frag) return S_FALSE;
        tt::UnwindUndo f_u(frag, uia_unwind_release);
        IRawElementProviderFragment_ *cur = nullptr;
        HRESULT nhr = E_FAIL;
        if (tt_probe_com_slots(frag, {3})) { tt::AppCall app; nhr = frag->Navigate(Nav_FirstChild, &cur); }
        tt::UnwindUndo cur_u(cur, uia_unwind_release);
        f_u.end();
        tt::com_release_safe(frag);
        cur_u.end();
        if (nhr != S_OK) { if (cur) tt::com_release_safe(cur); cur = nullptr; }
        tt::Box<std::unordered_set<uintptr_t>> seen;
        if (!seen) { if (cur) tt::com_release_safe(cur); return E_OUTOFMEMORY; }
        if (cur) {
            if (!tt::try_hash_insert_probe(*seen)) { tt::com_release_safe(cur); return E_OUTOFMEMORY; }
            seen->insert((uintptr_t)cur);
        }
        LONG idx = 1;
        while (cur && idx < varChild.lVal) {
            IRawElementProviderFragment_ *next = nullptr;
            HRESULT shr = E_FAIL;
            tt::UnwindUndo c_u(cur, uia_unwind_release);
            if (tt_probe_com_slots(cur, {3})) { tt::AppCall app; shr = cur->Navigate(Nav_NextSibling, &next); }
            tt::UnwindUndo next_u(next, uia_unwind_release);
            c_u.end();
            tt::com_release_safe(cur);
            next_u.end();
            if (shr != S_OK) {
                if (next) tt::com_release_safe(next);
                next = nullptr;
            } else if (next) {
                if (seen->find((uintptr_t)next) != seen->end()) {
                    tt::com_release_safe(next);
                    next = nullptr;
                } else if (!tt::try_hash_insert_probe(*seen)) {
                    tt::com_release_safe(next);
                    return E_OUTOFMEMORY;
                } else {
                    seen->insert((uintptr_t)next);
                }
            }
            cur = next;
            idx++;
        }
        if (!cur) return S_FALSE;
        tt::UnwindUndo c_u(cur, uia_unwind_release);
        IRawElementProviderSimple_ *psimp = nullptr;
        HRESULT qhr = uia_qi_local(cur, IID_IRawElementProviderSimple_, &psimp);
        tt::UnwindUndo ps_u(psimp, uia_unwind_release);
        c_u.end();
        tt::com_release_safe(cur);
        if (qhr != S_OK || !psimp) { ps_u.end(); if (psimp) tt::com_release_safe(psimp); return S_FALSE; }
        bool attached = uia_provider_has_host_or_root(psimp);
        auto *wrap = new (std::nothrow) UiaProviderIAccessible(psimp, attached);
        tt::UnwindUndo wrap_u(static_cast<IUnknown *>(wrap), uia_unwind_release);
        ps_u.end();
        tt::com_release_safe(psimp);
        wrap_u.end();
        if (!wrap) return E_OUTOFMEMORY;
        IDispatch *disp = static_cast<IDispatch *>(wrap);
        if (!uia_poke(ppdispChild, disp)) {
            wrap->Release();
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI get_accName(VARIANT varChild, BSTR *pszName) override
    {
        if (!pszName || !tt_mem_writable(pszName, sizeof(*pszName))) return E_INVALIDARG;
        *pszName = nullptr;
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        return get_bstr_prop(PROP_Name, PROP_Legacy_Name, pszName);
    }
    HRESULT WINAPI get_accValue(VARIANT varChild, BSTR *pszValue) override
    {
        if (!pszValue || !tt_mem_writable(pszValue, sizeof(*pszValue))) return E_INVALIDARG;
        *pszValue = nullptr;
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        return get_bstr_prop(PROP_Value_Value, PROP_Legacy_Value, pszValue);
    }
    HRESULT WINAPI get_accDescription(VARIANT varChild, BSTR *pszDescription) override
    {
        if (!pszDescription || !tt_mem_writable(pszDescription, sizeof(*pszDescription))) return E_INVALIDARG;
        *pszDescription = nullptr;
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        return get_bstr_prop(PROP_Legacy_Description, PROP_HelpText, pszDescription);
    }
    HRESULT WINAPI get_accRole(VARIANT varChild, VARIANT *pvarRole) override
    {
        if (!pvarRole || !tt_mem_writable(pvarRole, sizeof(*pvarRole))) return E_INVALIDARG;
        tt_VariantInit(pvarRole);
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        UiaSelfPin<UiaProviderIAccessible> self_pin(this);
        VARIANT v;
        if (get_prop(PROP_Legacy_Role, &v) == S_OK && v.vt == VT_I4 && v.lVal != 0)
            return uia_poke(pvarRole, v) ? S_OK : E_INVALIDARG;
        tt_VariantClear(&v);
        LONG role = 10; /* ROLE_SYSTEM_CLIENT */
        if (get_prop(PROP_ControlType, &v) == S_OK && v.vt == VT_I4) role = ct_to_msaa_role(v.lVal);
        tt_VariantClear(&v);
        VARIANT res = {};
        res.vt = VT_I4;
        res.lVal = role;
        return uia_poke(pvarRole, res) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI get_accState(VARIANT varChild, VARIANT *pvarState) override
    {
        if (!pvarState || !tt_mem_writable(pvarState, sizeof(*pvarState))) return E_INVALIDARG;
        tt_VariantInit(pvarState);
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        UiaSelfPin<UiaProviderIAccessible> self_pin(this);
        VARIANT v;
        if (get_prop(PROP_Legacy_State, &v) == S_OK && v.vt == VT_I4)
            return uia_poke(pvarState, v) ? S_OK : E_INVALIDARG;
        tt_VariantClear(&v);
        LONG st = 0;
        if (get_prop(PROP_IsEnabled, &v) == S_OK && v.vt == VT_BOOL && v.boolVal == 0) st |= 0x1; /* STATE_SYSTEM_UNAVAILABLE */
        tt_VariantClear(&v);
        if (get_prop(PROP_HasKeyboardFocus, &v) == S_OK && v.vt == VT_BOOL && v.boolVal != 0) st |= 0x4; /* STATE_SYSTEM_FOCUSED */
        tt_VariantClear(&v);
        if (get_prop(PROP_IsKeyboardFocusable, &v) == S_OK && v.vt == VT_BOOL && v.boolVal != 0) st |= 0x100000; /* STATE_SYSTEM_FOCUSABLE */
        tt_VariantClear(&v);
        if (get_prop(PROP_IsOffscreen, &v) == S_OK && v.vt == VT_BOOL && v.boolVal != 0) st |= 0x10000; /* STATE_SYSTEM_OFFSCREEN */
        tt_VariantClear(&v);
        VARIANT res = {};
        res.vt = VT_I4;
        res.lVal = st;
        return uia_poke(pvarState, res) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI get_accHelp(VARIANT varChild, BSTR *pszHelp) override
    {
        if (!pszHelp || !tt_mem_writable(pszHelp, sizeof(*pszHelp))) return E_INVALIDARG;
        *pszHelp = nullptr;
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        return get_bstr_prop(PROP_Legacy_Help, PROP_HelpText, pszHelp);
    }
    HRESULT WINAPI get_accHelpTopic(BSTR *pszHelpFile, VARIANT varChild, LONG *pidTopic) override
    {
        (void)varChild;
        if (pszHelpFile && tt_mem_writable(pszHelpFile, sizeof(*pszHelpFile))) *pszHelpFile = nullptr;
        if (pidTopic && tt_mem_writable(pidTopic, sizeof(*pidTopic))) *pidTopic = 0;
        return S_FALSE;
    }
    HRESULT WINAPI get_accKeyboardShortcut(VARIANT varChild, BSTR *pszKeyboardShortcut) override
    {
        if (!pszKeyboardShortcut || !tt_mem_writable(pszKeyboardShortcut, sizeof(*pszKeyboardShortcut))) return E_INVALIDARG;
        *pszKeyboardShortcut = nullptr;
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        return get_bstr_prop(PROP_AccessKey, PROP_AcceleratorKey, pszKeyboardShortcut);
    }
    HRESULT WINAPI get_accFocus(VARIANT *pvarChild) override
    {
        if (!pvarChild || !tt_mem_writable(pvarChild, sizeof(*pvarChild))) return E_INVALIDARG;
        tt_VariantInit(pvarChild);
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        VARIANT v;
        if (get_prop(PROP_HasKeyboardFocus, &v) == S_OK && v.vt == VT_BOOL && v.boolVal != 0) {
            tt_VariantClear(&v);
            VARIANT res = {};
            res.vt = VT_I4;
            res.lVal = 0;
            return uia_poke(pvarChild, res) ? S_OK : E_INVALIDARG;
        }
        tt_VariantClear(&v);
        return S_FALSE;
    }
    HRESULT WINAPI get_accSelection(VARIANT *pvarChildren) override
    {
        if (!pvarChildren || !tt_mem_writable(pvarChildren, sizeof(*pvarChildren))) return E_INVALIDARG;
        tt_VariantInit(pvarChildren);
        return S_FALSE;
    }
    HRESULT WINAPI get_accDefaultAction(VARIANT varChild, BSTR *pszDefaultAction) override
    {
        if (!pszDefaultAction || !tt_mem_writable(pszDefaultAction, sizeof(*pszDefaultAction))) return E_INVALIDARG;
        *pszDefaultAction = nullptr;
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        return get_bstr_prop(PROP_Legacy_DefaultAction, 0, pszDefaultAction);
    }
    HRESULT WINAPI accSelect(LONG flagsSelect, VARIANT varChild) override
    {
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        UiaSelfPin<UiaProviderIAccessible> self_pin(this);
        if (flagsSelect & 1 /* SELFLAG_TAKEFOCUS */) {
            IRawElementProviderFragment_ *frag = nullptr;
            if (uia_qi_local(prov_, IID_IRawElementProviderFragment_, &frag) == S_OK && frag) {
                tt::UnwindUndo f_u(frag, uia_unwind_release);
                HRESULT hr = S_OK;
                if (tt_probe_com_slots(frag, {7})) { tt::AppCall app; hr = frag->SetFocus(); }
                f_u.end();
                tt::com_release_safe(frag);
                return hr;
            }
        }
        if (prov_ && tt_probe_com_slots(prov_, {4})) {
            IUnknown *pat = nullptr;
            { tt::AppCall app; prov_->GetPatternProvider(10010 /* SelectionItem */, &pat); }
            if (pat) {
                tt::UnwindUndo p_u(pat, uia_unwind_release);
                ISelectionItemProvider_ *si = nullptr;
                HRESULT hr = S_FALSE;
                if (uia_qi_local(pat, IID_ISelectionItemProvider_, &si) == S_OK && si) {
                    tt::UnwindUndo si_u(si, uia_unwind_release);
                    if (tt_probe_com_slots(si, {3})) { tt::AppCall app; hr = si->Select(); }
                    si_u.end();
                    tt::com_release_safe(si);
                }
                p_u.end();
                tt::com_release_safe(pat);
                return hr;
            }
        }
        return S_FALSE;
    }
    HRESULT WINAPI accLocation(LONG *pxLeft, LONG *pyTop, LONG *pcxWidth, LONG *pcyHeight, VARIANT varChild) override
    {
        if (!pxLeft || !pyTop || !pcxWidth || !pcyHeight ||
            !tt_mem_writable(pxLeft, sizeof(LONG)) || !tt_mem_writable(pyTop, sizeof(LONG)) ||
            !tt_mem_writable(pcxWidth, sizeof(LONG)) || !tt_mem_writable(pcyHeight, sizeof(LONG)))
            return E_INVALIDARG;
        *pxLeft = *pyTop = *pcxWidth = *pcyHeight = 0;
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        IRawElementProviderFragment_ *frag = nullptr;
        if (uia_qi_local(prov_, IID_IRawElementProviderFragment_, &frag) == S_OK && frag) {
            tt::UnwindUndo f_u(frag, uia_unwind_release);
            UiaRect_ rc = {};
            HRESULT hr = E_FAIL;
            if (tt_probe_com_slots(frag, {5})) { tt::AppCall app; hr = frag->get_BoundingRectangle(&rc); }
            f_u.end();
            tt::com_release_safe(frag);
            if (hr == S_OK) {
                LONG l = clamp_coord_long(rc.left), t = clamp_coord_long(rc.top);
                LONG w = clamp_coord_long(rc.width), h = clamp_coord_long(rc.height);
                if (!tt_mem_writable(pxLeft, sizeof(LONG)) || !tt_mem_writable(pyTop, sizeof(LONG)) ||
                    !tt_mem_writable(pcxWidth, sizeof(LONG)) || !tt_mem_writable(pcyHeight, sizeof(LONG)) ||
                    !uia_poke(pxLeft, l) || !uia_poke(pyTop, t) ||
                    !uia_poke(pcxWidth, w) || !uia_poke(pcyHeight, h))
                    return E_INVALIDARG;
                return S_OK;
            }
        }
        return S_FALSE;
    }
    HRESULT WINAPI accNavigate(LONG, VARIANT, VARIANT *pvarEndUpAt) override
    {
        if (!pvarEndUpAt || !tt_mem_writable(pvarEndUpAt, sizeof(*pvarEndUpAt))) return E_INVALIDARG;
        tt_VariantInit(pvarEndUpAt);
        return S_FALSE;
    }
    HRESULT WINAPI accHitTest(LONG, LONG, VARIANT *pvarChild) override
    {
        if (!pvarChild || !tt_mem_writable(pvarChild, sizeof(*pvarChild))) return E_INVALIDARG;
        tt_VariantInit(pvarChild);
        pvarChild->vt = VT_I4;
        pvarChild->lVal = 0;
        return S_OK;
    }
    HRESULT WINAPI accDoDefaultAction(VARIANT varChild) override
    {
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        if (!prov_ || !tt_probe_com_slots(prov_, {4})) return S_FALSE;
        UiaSelfPin<UiaProviderIAccessible> self_pin(this);
        IUnknown *pat = nullptr;
        { tt::AppCall app; prov_->GetPatternProvider(10000 /* Invoke */, &pat); }
        if (pat) {
            tt::UnwindUndo p_u(pat, uia_unwind_release);
            IInvokeProvider_ *inv = nullptr;
            HRESULT hr = S_FALSE;
            if (uia_qi_local(pat, IID_IInvokeProvider_, &inv) == S_OK && inv) {
                tt::UnwindUndo i_u(inv, uia_unwind_release);
                if (tt_probe_com_slots(inv, {3})) { tt::AppCall app; hr = inv->Invoke(); }
                i_u.end();
                tt::com_release_safe(inv);
            }
            p_u.end();
            tt::com_release_safe(pat);
            return hr;
        }
        { tt::AppCall app; prov_->GetPatternProvider(10015 /* Toggle */, &pat); }
        if (pat) {
            tt::UnwindUndo p_u(pat, uia_unwind_release);
            IToggleProvider_ *tog = nullptr;
            HRESULT hr = S_FALSE;
            if (uia_qi_local(pat, IID_IToggleProvider_, &tog) == S_OK && tog) {
                tt::UnwindUndo t_u(tog, uia_unwind_release);
                if (tt_probe_com_slots(tog, {3})) { tt::AppCall app; hr = tog->Toggle(); }
                t_u.end();
                tt::com_release_safe(tog);
            }
            p_u.end();
            tt::com_release_safe(pat);
            return hr;
        }
        return S_FALSE;
    }
    HRESULT WINAPI put_accName(VARIANT, BSTR) override { return E_NOTIMPL; }
    HRESULT WINAPI put_accValue(VARIANT varChild, BSTR szValue) override
    {
        if (!is_self_child(varChild)) return E_INVALIDARG;
        if (!attached_) return UIA_E_ELEMENTNOTAVAILABLE_;
        if (!prov_ || !tt_probe_com_slots(prov_, {4})) return S_FALSE;
        IUnknown *pat = nullptr;
        { tt::AppCall app; prov_->GetPatternProvider(10002 /* Value */, &pat); }
        if (!pat) return S_FALSE;
        tt::UnwindUndo p_u(pat, uia_unwind_release);
        IValueProvider_ *vp = nullptr;
        HRESULT hr = S_FALSE;
        if (uia_qi_local(pat, IID_IValueProvider_, &vp) == S_OK && vp) {
            tt::UnwindUndo v_u(vp, uia_unwind_release);
            if (tt_probe_com_slots(vp, {3})) { tt::AppCall app; hr = vp->SetValue(szValue); }
            v_u.end();
            tt::com_release_safe(vp);
        }
        p_u.end();
        tt::com_release_safe(pat);
        return hr;
    }
};

} /* namespace tt_uia */

static WINAPI HRESULT tt_UiaIAccessibleFromProvider(IRawElementProviderSimple_ *prov, DWORD flags, IAccessible_uia_ **pacc, VARIANT *pvarChild)
{
    if (!pacc || !pvarChild || !tt_mem_writable(pacc, sizeof(*pacc)) || !tt_mem_writable(pvarChild, sizeof(*pvarChild)))
        return E_INVALIDARG;
    *pacc = nullptr;
    tt_VariantInit(pvarChild);
    if (flags & ~1u /* UIA_IAFP_UNWRAP_BRIDGE */) return E_INVALIDARG;
    if (!tt_probe_com_iface(prov, 7, true)) return E_INVALIDARG;

    /* Unwrap via ILegacyIAccessibleProvider if the provider exposes an underlying IAccessible */
    ILegacyIAccessibleProvider_ *leg = nullptr;
    if (uia_qi_local(prov, IID_ILegacyIAccessibleProvider_, &leg) != S_OK || !leg) {
        IUnknown *pat = nullptr;
        if (tt_probe_com_slots(prov, {4})) {
            tt::AppCall app;
            prov->GetPatternProvider(10018 /* LegacyIAccessible */, &pat);
        }
        if (pat) {
            tt::UnwindUndo p_u(pat, uia_unwind_release);
            uia_qi_local(pat, IID_ILegacyIAccessibleProvider_, &leg);
            tt::UnwindUndo leg_u(leg, uia_unwind_release);
            p_u.end();
            tt::com_release_safe(pat);
            leg_u.end();
        }
    }
    if (leg) {
        tt::UnwindUndo l_u(leg, uia_unwind_release);
        IAccessible_uia_ *under = nullptr;
        int cid = 0;
        HRESULT ghr = E_FAIL;
        if (tt_probe_com_slots(leg, {6})) { tt::AppCall app; ghr = leg->GetIAccessible(&under); }
        if (ghr == S_OK && under && tt_probe_com_iface(under, 3, true)) {
            tt::UnwindUndo u_u(under, uia_unwind_release);
            if (tt_probe_com_slots(leg, {7})) { tt::AppCall app; leg->get_ChildId(&cid); }
            l_u.end();
            tt::com_release_safe(leg);
            u_u.end();
            VARIANT vc = {};
            vc.vt = VT_I4;
            vc.lVal = cid;
            if (!tt_mem_writable(pacc, sizeof(*pacc)) || !tt_mem_writable(pvarChild, sizeof(*pvarChild)) ||
                !uia_poke(pvarChild, vc) || !uia_poke(pacc, under)) {
                VARIANT zv = {};
                uia_poke(pvarChild, zv);
                tt::com_release_safe(under);
                return E_INVALIDARG;
            }
            return S_OK;
        }
        if (under) tt::com_release_safe(under);
        l_u.end();
        tt::com_release_safe(leg);
    }

    bool attached = uia_provider_has_host_or_root(prov);
    auto *bridge = new (std::nothrow) UiaProviderIAccessible(prov, attached);
    if (!bridge) return E_OUTOFMEMORY;
    VARIANT vc = {};
    vc.vt = VT_I4;
    vc.lVal = 0; /* CHILDID_SELF */
    IAccessible_uia_ *out_acc = static_cast<IAccessible_uia_ *>(bridge);
    if (!tt_mem_writable(pacc, sizeof(*pacc)) || !tt_mem_writable(pvarChild, sizeof(*pvarChild)) ||
        !uia_poke(pvarChild, vc) || !uia_poke(pacc, out_acc)) {
        VARIANT zv = {};
        uia_poke(pvarChild, zv);
        bridge->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_UiaProviderForNonClient(HWND hwnd, LONG idObject, LONG idChild, IRawElementProviderSimple_ **elprov)
{
    (void)idObject; (void)idChild;
    if (!elprov || !tt_mem_writable(elprov, sizeof(*elprov))) return E_INVALIDARG;
    *elprov = nullptr;
    if (!is_valid_hwnd(hwnd)) return E_INVALIDARG;
    return tt_UiaHostProviderFromHwnd(hwnd, elprov);
}

static WINAPI HRESULT tt_UiaRaiseActiveTextPositionChangedEvent(IRawElementProviderSimple_ *provider, void *textRange)
{
    if (!tt_probe_com_iface(provider, 7, true)) return E_INVALIDARG;
    ITextRangeProvider_ *trp = nullptr;
    if (textRange) {
        if (!tt_probe_com_iface(textRange, 3, true)) return E_INVALIDARG;
        uia_qi_local(reinterpret_cast<IUnknown *>(textRange), IID_ITextRangeProvider_, &trp);
        if (trp && !tt_probe_com_iface(trp, 3, true)) trp = nullptr;
    }
    tt::UnwindUndo trp_u(trp, uia_unwind_release);
    UiaEventArgs_ args = { EvArgs_Simple, EVT_ActiveTextPositionChanged };
    dispatch_uia_event(provider, EVT_ActiveTextPositionChanged, 0, &args, nullptr, 0, nullptr, 0, trp);
    trp_u.end();
    tt::com_release_safe(trp);
    return S_OK;
}

/* ---- UIA Pattern & TextRange C APIs (exact i386 @N & x64 ms_abi signatures) ---- */
template <class Iface>
static HRESULT acquire_pattern_iface(void *hobj, const GUID &iid, size_t slot, Iface **out)
{
    *out = nullptr;
    UiaPatternObj *p = acquire_pattern(hobj);
    if (!p) return E_INVALIDARG;
    tt::UnwindUndo p_u(p, uia_unwind_release);
    IUnknown *prov = p->provider;
    Iface *iface = nullptr;
    HRESULT qhr = prov ? uia_qi_local(prov, iid, &iface) : E_NOINTERFACE;
    tt::UnwindUndo iface_u((qhr == S_OK && iface) ? iface : nullptr, uia_unwind_release);
    p_u.end();
    release_pattern(p);
    iface_u.end();
    if (qhr != S_OK || !iface) return UIA_E_NOTSUPPORTED_;
    if (!tt_probe_com_slots(iface, {slot})) {
        tt::com_release_safe(iface);
        return E_FAIL;
    }
    *out = iface;
    return S_OK;
}

static HRESULT acquire_textrange_iface(void *hobj, size_t slot, ITextRangeProvider_ **out)
{
    *out = nullptr;
    UiaTextRangeObj *r = acquire_textrange(hobj);
    if (!r) return E_INVALIDARG;
    tt::UnwindUndo r_u(r, uia_unwind_release);
    IUnknown *prov = r->provider;
    ITextRangeProvider_ *trp = nullptr;
    HRESULT qhr = prov ? uia_qi_local(prov, IID_ITextRangeProvider_, &trp) : E_NOINTERFACE;
    tt::UnwindUndo trp_u((qhr == S_OK && trp) ? trp : nullptr, uia_unwind_release);
    r_u.end();
    release_textrange(r);
    trp_u.end();
    if (qhr != S_OK || !trp) return UIA_E_NOTSUPPORTED_;
    if (!tt_probe_com_slots(trp, {slot})) {
        tt::com_release_safe(trp);
        return E_FAIL;
    }
    *out = trp;
    return S_OK;
}

static HRESULT wrap_tr_handle(ITextRangeProvider_ *trp, void **out)
{
    if (!trp) { *out = nullptr; return S_OK; }
    auto *obj = UiaTextRangeObj::create(trp);
    if (!obj) { tt::com_release_safe(trp); return E_OUTOFMEMORY; }
    void *h = static_cast<void *>(obj);
    if (!uia_poke(out, h)) { tt_UiaTextRangeRelease(h); return E_POINTER; }
    return S_OK;
}

static HRESULT wrap_node_handle(IRawElementProviderSimple_ *raw, void **out)
{
    if (!raw) { *out = nullptr; return S_OK; }
    tt::UnwindUndo raw_u(raw, uia_unwind_release);
    HRESULT hr = tt_UiaNodeFromProvider(raw, out);
    raw_u.end();
    tt::com_release_safe(raw);
    return hr;
}

static HRESULT unwrap_node_prov(void *hnode, IRawElementProviderSimple_ **out_prov)
{
    *out_prov = nullptr;
    if (!hnode) return S_OK;
    UiaNode *node = acquire_node(hnode);
    if (!node) return E_INVALIDARG;
    HWND hwnd = nullptr;
    bool disc = false;
    snapshot_node_provider(node, out_prov, &hwnd, &disc);
    node->Release();
    if (disc) { tt::com_release_safe(*out_prov); *out_prov = nullptr; return UIA_E_ELEMENTNOTAVAILABLE_; }
    return S_OK;
}

struct SaRawUndoState { SAFEARRAY *sa; bool locked; };
static void uia_unwind_sa_raw(void *p)
{
    auto *st = static_cast<SaRawUndoState *>(p);
    SAFEARRAY *sa = st->sa;
    bool locked = st->locked;
    delete st;
    if (locked) sa_unaccess(sa);
    if (sa) sa_destroy(sa);
}
static void uia_unwind_sa(void *p) { if (p) sa_destroy((SAFEARRAY *)p); }

static HRESULT wrap_tr_safearray(SAFEARRAY *raw_sa, SAFEARRAY **out_sa)
{
    *out_sa = nullptr;
    if (!raw_sa) return S_OK;
    size_t count = 0, bytes = 0;
    if (!sa_validate_1d(raw_sa, sizeof(void *), VT_UNKNOWN, true, 0, &count, &bytes) || count > UINT32_MAX) {
        sa_destroy(raw_sa);
        return E_FAIL;
    }
    void *data = nullptr;
    if (count && sa_access(raw_sa, &data) != S_OK) { sa_destroy(raw_sa); return E_FAIL; }
    if (count && (!data || !tt_mem_readable(data, bytes))) {
        sa_unaccess(raw_sa);
        sa_destroy(raw_sa);
        return E_FAIL;
    }
    auto *raw_st = new (std::nothrow) SaRawUndoState{ raw_sa, count != 0 };
    if (!raw_st) {
        if (count) sa_unaccess(raw_sa);
        sa_destroy(raw_sa);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo raw_u(raw_st, uia_unwind_sa_raw);
    SAFEARRAY *res = sa_create_vec(VT_UNKNOWN, 0, (ULONG)count);
    if (!res) {
        raw_u.end();
        uia_unwind_sa_raw(raw_st);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo res_u(res, uia_unwind_sa);
    HRESULT hr = S_OK;
    for (size_t i = 0; i < count; i++) {
        IUnknown *elem = ((IUnknown **)data)[i];
        ITextRangeProvider_ *trp = nullptr;
        if (elem) uia_qi_local(elem, IID_ITextRangeProvider_, &trp);
        tt::UnwindUndo trp_u(trp, uia_unwind_release);
        auto *obj = trp ? UiaTextRangeObj::create(trp) : nullptr;
        trp_u.end();
        if (trp && !obj) { tt::com_release_safe(trp); hr = E_OUTOFMEMORY; break; }
        LONG idx = (LONG)i;
        hr = sa_put_elem(res, &idx, obj);
        if (obj) obj->Release();
        if (hr < 0) break;
    }
    raw_u.end();
    uia_unwind_sa_raw(raw_st);
    res_u.end();
    if (hr < 0) { sa_destroy(res); return hr; }
    *out_sa = res;
    return S_OK;
}

static HRESULT wrap_node_safearray(SAFEARRAY *raw_sa, SAFEARRAY **out_sa)
{
    *out_sa = nullptr;
    if (!raw_sa) return S_OK;
    size_t count = 0, bytes = 0;
    if (!sa_validate_1d(raw_sa, sizeof(void *), VT_UNKNOWN, true, 0, &count, &bytes) || count > UINT32_MAX) {
        sa_destroy(raw_sa);
        return E_FAIL;
    }
    void *data = nullptr;
    if (count && sa_access(raw_sa, &data) != S_OK) { sa_destroy(raw_sa); return E_FAIL; }
    if (count && (!data || !tt_mem_readable(data, bytes))) {
        sa_unaccess(raw_sa);
        sa_destroy(raw_sa);
        return E_FAIL;
    }
    auto *raw_st = new (std::nothrow) SaRawUndoState{ raw_sa, count != 0 };
    if (!raw_st) {
        if (count) sa_unaccess(raw_sa);
        sa_destroy(raw_sa);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo raw_u(raw_st, uia_unwind_sa_raw);
    SAFEARRAY *res = sa_create_vec(VT_UNKNOWN, 0, (ULONG)count);
    if (!res) {
        raw_u.end();
        uia_unwind_sa_raw(raw_st);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo res_u(res, uia_unwind_sa);
    HRESULT hr = S_OK;
    for (size_t i = 0; i < count; i++) {
        IUnknown *elem = ((IUnknown **)data)[i];
        IRawElementProviderSimple_ *sp = nullptr;
        if (elem) uia_qi_local(elem, IID_IRawElementProviderSimple_, &sp);
        void *hn = nullptr;
        if (sp) {
            tt::UnwindUndo sp_u(sp, uia_unwind_release);
            hr = tt_UiaNodeFromProvider(sp, &hn);
            sp_u.end();
            tt::com_release_safe(sp);
        }
        if (hr < 0) break;
        LONG idx = (LONG)i;
        hr = sa_put_elem(res, &idx, hn);
        if (hn) tt_UiaNodeRelease(hn);
        if (hr < 0) break;
    }
    raw_u.end();
    uia_unwind_sa_raw(raw_st);
    res_u.end();
    if (hr < 0) { sa_destroy(res); return hr; }
    *out_sa = res;
    return S_OK;
}

static WINAPI HRESULT tt_DockPattern_SetDockPosition(void *hobj, int dockPos)
{
    IDockProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IDockProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->SetDockPosition(dockPos); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_ExpandCollapsePattern_Collapse(void *hobj)
{
    IExpandCollapseProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IExpandCollapseProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Collapse(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_ExpandCollapsePattern_Expand(void *hobj)
{
    IExpandCollapseProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IExpandCollapseProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Expand(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_GridPattern_GetItem(void *hobj, int row, int col, void **pResult)
{
    if (!pResult || !tt_mem_writable(pResult, sizeof(*pResult))) return E_INVALIDARG;
    *pResult = nullptr;
    IGridProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IGridProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    IRawElementProviderSimple_ *raw = nullptr;
    { tt::AppCall app; hr = p->GetItem(row, col, &raw); }
    tt::UnwindUndo raw_u(raw, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    raw_u.end();
    if (hr < 0) { tt::com_release_safe(raw); return hr; }
    return wrap_node_handle(raw, pResult);
}
static WINAPI HRESULT tt_InvokePattern_Invoke(void *hobj)
{
    IInvokeProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IInvokeProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Invoke(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_ItemContainerPattern_FindItemByProperty(void *hobj, void *pStartAfter, int propId, VARIANT val, void **pFound)
{
    if (!pFound || !tt_mem_writable(pFound, sizeof(*pFound))) return E_INVALIDARG;
    *pFound = nullptr;
    IRawElementProviderSimple_ *start_p = nullptr;
    HRESULT hr = unwrap_node_prov(pStartAfter, &start_p);
    if (hr < 0) return hr;
    tt::UnwindUndo su(start_p, uia_unwind_release);
    IItemContainerProvider_ *p = nullptr;
    hr = acquire_pattern_iface(hobj, IID_IItemContainerProvider_, 3, &p);
    if (hr < 0) { su.end(); tt::com_release_safe(start_p); return hr; }
    tt::UnwindUndo u(p, uia_unwind_release);
    IRawElementProviderSimple_ *found = nullptr;
    { tt::AppCall app; hr = p->FindItemByProperty(start_p, propId, val, &found); }
    tt::UnwindUndo found_u(found, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    su.end(); tt::com_release_safe(start_p);
    found_u.end();
    if (hr < 0) { tt::com_release_safe(found); return hr; }
    return wrap_node_handle(found, pFound);
}
static WINAPI HRESULT tt_LegacyIAccessiblePattern_DoDefaultAction(void *hobj)
{
    ILegacyIAccessibleProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ILegacyIAccessibleProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->DoDefaultAction(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_LegacyIAccessiblePattern_GetIAccessible(void *hobj, void **ppAccessible)
{
    if (!ppAccessible || !tt_mem_writable(ppAccessible, sizeof(*ppAccessible))) return E_INVALIDARG;
    *ppAccessible = nullptr;
    ILegacyIAccessibleProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ILegacyIAccessibleProvider_, 6, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    IAccessible_uia_ *acc = nullptr;
    { tt::AppCall app; hr = p->GetIAccessible(&acc); }
    tt::UnwindUndo acc_u(acc, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    acc_u.end();
    if (hr < 0) { tt::com_release_safe(acc); return hr; }
    if (!uia_poke(ppAccessible, (void *)acc)) { tt::com_release_safe(acc); return E_POINTER; }
    return hr;
}
static WINAPI HRESULT tt_LegacyIAccessiblePattern_Select(void *hobj, LONG flagsSelect)
{
    ILegacyIAccessibleProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ILegacyIAccessibleProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Select(flagsSelect); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_LegacyIAccessiblePattern_SetValue(void *hobj, const WCHAR *szValue)
{
    size_t slen = 0;
    if (szValue && !tt_peek_len(szValue, &slen)) return E_INVALIDARG;
    ILegacyIAccessibleProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ILegacyIAccessibleProvider_, 5, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->SetValue(szValue); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_MultipleViewPattern_GetViewName(void *hobj, int viewId, BSTR *ppStr)
{
    if (!ppStr || !tt_mem_writable(ppStr, sizeof(*ppStr))) return E_INVALIDARG;
    *ppStr = nullptr;
    IMultipleViewProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IMultipleViewProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->GetViewName(viewId, ppStr); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_MultipleViewPattern_SetCurrentView(void *hobj, int viewId)
{
    IMultipleViewProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IMultipleViewProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->SetCurrentView(viewId); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_RangeValuePattern_SetValue(void *hobj, double val)
{
    IRangeValueProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IRangeValueProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->SetValue(val); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_ScrollItemPattern_ScrollIntoView(void *hobj)
{
    IScrollItemProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IScrollItemProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->ScrollIntoView(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_ScrollPattern_Scroll(void *hobj, int horizAmount, int vertAmount)
{
    IScrollProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IScrollProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Scroll(horizAmount, vertAmount); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_ScrollPattern_SetScrollPercent(void *hobj, double horizPct, double vertPct)
{
    IScrollProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IScrollProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->SetScrollPercent(horizPct, vertPct); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_SelectionItemPattern_AddToSelection(void *hobj)
{
    ISelectionItemProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ISelectionItemProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->AddToSelection(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_SelectionItemPattern_RemoveFromSelection(void *hobj)
{
    ISelectionItemProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ISelectionItemProvider_, 5, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->RemoveFromSelection(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_SelectionItemPattern_Select(void *hobj)
{
    ISelectionItemProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ISelectionItemProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Select(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_SynchronizedInputPattern_Cancel(void *hobj)
{
    ISynchronizedInputProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ISynchronizedInputProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Cancel(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_SynchronizedInputPattern_StartListening(void *hobj, int inputType)
{
    ISynchronizedInputProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ISynchronizedInputProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->StartListening(inputType); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextPattern_GetSelection(void *hobj, SAFEARRAY **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ITextProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    SAFEARRAY *raw = nullptr;
    { tt::AppCall app; hr = p->GetSelection(&raw); }
    tt::UnwindUndo raw_u(raw, uia_unwind_sa_destroy);
    u.end(); tt::com_release_safe(p);
    raw_u.end();
    if (hr < 0) { if (raw) sa_destroy(raw); return hr; }
    return wrap_tr_safearray(raw, pRetVal);
}
static WINAPI HRESULT tt_TextPattern_GetVisibleRanges(void *hobj, SAFEARRAY **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ITextProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    SAFEARRAY *raw = nullptr;
    { tt::AppCall app; hr = p->GetVisibleRanges(&raw); }
    tt::UnwindUndo raw_u(raw, uia_unwind_sa_destroy);
    u.end(); tt::com_release_safe(p);
    raw_u.end();
    if (hr < 0) { if (raw) sa_destroy(raw); return hr; }
    return wrap_tr_safearray(raw, pRetVal);
}
static WINAPI HRESULT tt_TextPattern_RangeFromChild(void *hobj, void *hnodeChild, void **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    if (!hnodeChild) return E_INVALIDARG;
    IRawElementProviderSimple_ *child_p = nullptr;
    HRESULT hr = unwrap_node_prov(hnodeChild, &child_p);
    if (hr < 0) return hr;
    tt::UnwindUndo cu(child_p, uia_unwind_release);
    ITextProvider_ *p = nullptr;
    hr = acquire_pattern_iface(hobj, IID_ITextProvider_, 5, &p);
    if (hr < 0) { cu.end(); tt::com_release_safe(child_p); return hr; }
    tt::UnwindUndo u(p, uia_unwind_release);
    ITextRangeProvider_ *trp = nullptr;
    { tt::AppCall app; hr = p->RangeFromChild(child_p, &trp); }
    tt::UnwindUndo trp_u(trp, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    cu.end(); tt::com_release_safe(child_p);
    trp_u.end();
    if (hr < 0) { tt::com_release_safe(trp); return hr; }
    return wrap_tr_handle(trp, pRetVal);
}
static WINAPI HRESULT tt_TextPattern_RangeFromPoint(void *hobj, UiaPoint_ point, void **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ITextProvider_, 6, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    ITextRangeProvider_ *trp = nullptr;
    { tt::AppCall app; hr = p->RangeFromPoint(point, &trp); }
    tt::UnwindUndo trp_u(trp, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    trp_u.end();
    if (hr < 0) { tt::com_release_safe(trp); return hr; }
    return wrap_tr_handle(trp, pRetVal);
}
static WINAPI HRESULT tt_TextPattern_get_DocumentRange(void *hobj, void **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ITextProvider_, 7, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    ITextRangeProvider_ *trp = nullptr;
    { tt::AppCall app; hr = p->get_DocumentRange(&trp); }
    tt::UnwindUndo trp_u(trp, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    trp_u.end();
    if (hr < 0) { tt::com_release_safe(trp); return hr; }
    return wrap_tr_handle(trp, pRetVal);
}
static WINAPI HRESULT tt_TextPattern_get_SupportedTextSelection(void *hobj, int *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = 0;
    ITextProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ITextProvider_, 8, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->get_SupportedTextSelection(pRetVal); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_AddToSelection(void *hobj)
{
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 17, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->AddToSelection(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_Clone(void *hobj, void **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    ITextRangeProvider_ *cloned = nullptr;
    { tt::AppCall app; hr = p->Clone(&cloned); }
    tt::UnwindUndo cloned_u(cloned, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    cloned_u.end();
    if (hr < 0) { tt::com_release_safe(cloned); return hr; }
    return wrap_tr_handle(cloned, pRetVal);
}
static WINAPI HRESULT tt_TextRange_Compare(void *hobj, void *range, BOOL *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = FALSE;
    ITextRangeProvider_ *p = nullptr, *other = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u1(p, uia_unwind_release);
    hr = acquire_textrange_iface(range, 3, &other);
    if (hr < 0) { u1.end(); tt::com_release_safe(p); return hr; }
    tt::UnwindUndo u2(other, uia_unwind_release);
    { tt::AppCall app; hr = p->Compare(other, pRetVal); }
    u2.end(); tt::com_release_safe(other);
    u1.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_CompareEndpoints(void *hobj, int endpoint, void *targetRange, int targetEndpoint, int *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = 0;
    ITextRangeProvider_ *p = nullptr, *other = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 5, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u1(p, uia_unwind_release);
    hr = acquire_textrange_iface(targetRange, 3, &other);
    if (hr < 0) { u1.end(); tt::com_release_safe(p); return hr; }
    tt::UnwindUndo u2(other, uia_unwind_release);
    { tt::AppCall app; hr = p->CompareEndpoints(endpoint, other, targetEndpoint, pRetVal); }
    u2.end(); tt::com_release_safe(other);
    u1.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_ExpandToEnclosingUnit(void *hobj, int unit)
{
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 6, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->ExpandToEnclosingUnit(unit); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_FindAttribute(void *hobj, int attrId, VARIANT val, BOOL backward, void **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 7, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    ITextRangeProvider_ *found = nullptr;
    { tt::AppCall app; hr = p->FindAttribute(attrId, val, backward, &found); }
    tt::UnwindUndo found_u(found, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    found_u.end();
    if (hr < 0) { tt::com_release_safe(found); return hr; }
    return wrap_tr_handle(found, pRetVal);
}
static WINAPI HRESULT tt_TextRange_FindText(void *hobj, BSTR text, BOOL backward, BOOL ignoreCase, void **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 8, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    ITextRangeProvider_ *found = nullptr;
    { tt::AppCall app; hr = p->FindText(text, backward, ignoreCase, &found); }
    tt::UnwindUndo found_u(found, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    found_u.end();
    if (hr < 0) { tt::com_release_safe(found); return hr; }
    return wrap_tr_handle(found, pRetVal);
}
static WINAPI HRESULT tt_TextRange_GetAttributeValue(void *hobj, int attrId, VARIANT *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    tt_VariantInit(pRetVal);
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 9, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->GetAttributeValue(attrId, pRetVal); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_GetBoundingRectangles(void *hobj, SAFEARRAY **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 10, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->GetBoundingRectangles(pRetVal); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_GetChildren(void *hobj, SAFEARRAY **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 20, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    SAFEARRAY *raw = nullptr;
    { tt::AppCall app; hr = p->GetChildren(&raw); }
    tt::UnwindUndo raw_u(raw, uia_unwind_sa_destroy);
    u.end(); tt::com_release_safe(p);
    raw_u.end();
    if (hr < 0) { if (raw) sa_destroy(raw); return hr; }
    return wrap_node_safearray(raw, pRetVal);
}
static WINAPI HRESULT tt_TextRange_GetEnclosingElement(void *hobj, void **pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 11, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    IRawElementProviderSimple_ *raw = nullptr;
    { tt::AppCall app; hr = p->GetEnclosingElement(&raw); }
    tt::UnwindUndo raw_u(raw, uia_unwind_release);
    u.end(); tt::com_release_safe(p);
    raw_u.end();
    if (hr < 0) { tt::com_release_safe(raw); return hr; }
    return wrap_node_handle(raw, pRetVal);
}
static WINAPI HRESULT tt_TextRange_GetText(void *hobj, int maxLength, BSTR *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = nullptr;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 12, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->GetText(maxLength, pRetVal); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_Move(void *hobj, int unit, int count, int *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = 0;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 13, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Move(unit, count, pRetVal); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_MoveEndpointByRange(void *hobj, int endpoint, void *targetRange, int targetEndpoint)
{
    ITextRangeProvider_ *p = nullptr, *other = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 15, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u1(p, uia_unwind_release);
    hr = acquire_textrange_iface(targetRange, 3, &other);
    if (hr < 0) { u1.end(); tt::com_release_safe(p); return hr; }
    tt::UnwindUndo u2(other, uia_unwind_release);
    { tt::AppCall app; hr = p->MoveEndpointByRange(endpoint, other, targetEndpoint); }
    u2.end(); tt::com_release_safe(other);
    u1.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_MoveEndpointByUnit(void *hobj, int endpoint, int unit, int count, int *pRetVal)
{
    if (!pRetVal || !tt_mem_writable(pRetVal, sizeof(*pRetVal))) return E_INVALIDARG;
    *pRetVal = 0;
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 14, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->MoveEndpointByUnit(endpoint, unit, count, pRetVal); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_RemoveFromSelection(void *hobj)
{
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 18, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->RemoveFromSelection(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_ScrollIntoView(void *hobj, BOOL alignToTop)
{
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 19, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->ScrollIntoView(alignToTop); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TextRange_Select(void *hobj)
{
    ITextRangeProvider_ *p = nullptr;
    HRESULT hr = acquire_textrange_iface(hobj, 16, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Select(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TogglePattern_Toggle(void *hobj)
{
    IToggleProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IToggleProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Toggle(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TransformPattern_Move(void *hobj, double x, double y)
{
    ITransformProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ITransformProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Move(x, y); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TransformPattern_Resize(void *hobj, double width, double height)
{
    ITransformProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ITransformProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Resize(width, height); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_TransformPattern_Rotate(void *hobj, double degrees)
{
    ITransformProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_ITransformProvider_, 5, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Rotate(degrees); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_ValuePattern_SetValue(void *hobj, const WCHAR *val)
{
    size_t slen = 0;
    if (val && !tt_peek_len(val, &slen)) return E_INVALIDARG;
    IValueProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IValueProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->SetValue(val); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_VirtualizedItemPattern_Realize(void *hobj)
{
    IVirtualizedItemProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IVirtualizedItemProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Realize(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_WindowPattern_Close(void *hobj)
{
    IWindowProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IWindowProvider_, 4, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->Close(); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_WindowPattern_SetWindowVisualState(void *hobj, int state)
{
    IWindowProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IWindowProvider_, 3, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->SetVisualState(state); }
    u.end(); tt::com_release_safe(p);
    return hr;
}
static WINAPI HRESULT tt_WindowPattern_WaitForInputIdle(void *hobj, int milliseconds, BOOL *pResult)
{
    if (!pResult || !tt_mem_writable(pResult, sizeof(*pResult))) return E_INVALIDARG;
    *pResult = FALSE;
    IWindowProvider_ *p = nullptr;
    HRESULT hr = acquire_pattern_iface(hobj, IID_IWindowProvider_, 5, &p);
    if (hr < 0) return hr;
    tt::UnwindUndo u(p, uia_unwind_release);
    { tt::AppCall app; hr = p->WaitForInputIdle(milliseconds, pResult); }
    u.end(); tt::com_release_safe(p);
    return hr;
}

WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);

static WINAPI HRESULT tt_uia_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    if (!ppv || !tt_mem_writable(ppv, sizeof *ppv)) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof *rclsid) || !tt_mem_readable(riid, sizeof *riid))
        return E_INVALIDARG;
    GUID c = {}, i = {};
    memcpy(&c, rclsid, sizeof c);
    memcpy(&i, riid, sizeof i);
    if (c == CLSID_CUIAutomation_ || c == CLSID_CUIAutomation8_) {
        UiaClassFactory *cf = new (std::nothrow) UiaClassFactory(c == CLSID_CUIAutomation8_);
        if (!cf) return E_OUTOFMEMORY;
        HRESULT hr = cf->QueryInterface(i, ppv);
        cf->Release();
        return hr;
    }
    static constexpr GUID kClsidRegistrar = { 0x6e29fabf, 0x9977, 0x42d1, { 0x8d, 0x0e, 0xca, 0x7e, 0x61, 0xad, 0x87, 0xe6 } };
    if (c == kClsidRegistrar) {
        HRESULT hr = tt_com_builtin_class_object(c, i, ppv);
        return hr == REGDB_E_CLASSNOTREG ? CLASS_E_CLASSNOTAVAILABLE_ : hr;
    }
    return CLASS_E_CLASSNOTAVAILABLE_;
}

static WINAPI void tt_IgnoreLeaksInCurrentlyTrackedMemory(void)
{
    pthread_mutex_lock(&g_uia_lock);
    g_uia_leak_baseline = g_live_nodes.size() + g_live_elements.size() + g_events.size();
    pthread_mutex_unlock(&g_uia_lock);
}

static WINAPI BOOL tt_PostTestCheckForLeaks(void)
{
    pthread_mutex_lock(&g_uia_lock);
    size_t cur = g_live_nodes.size() + g_live_elements.size() + g_events.size();
    bool clean = (cur <= g_uia_leak_baseline);
    pthread_mutex_unlock(&g_uia_lock);
    return clean ? TRUE : FALSE;
}

static WINAPI HRESULT tt_UpdateErrorLoggingCallback(void *pfnCallback)
{
    if (pfnCallback && !tt_code_callable(pfnCallback)) return E_INVALIDARG;
    pthread_mutex_lock(&g_uia_lock);
    g_uia_error_log_callback = pfnCallback;
    pthread_mutex_unlock(&g_uia_lock);
    return S_OK;
}

static int32_t g_uia_ignore_leaks_depth = 0;

static WINAPI BOOL tt_IsIgnoringLeaks(void)
{
    return __atomic_load_n(&g_uia_ignore_leaks_depth, __ATOMIC_ACQUIRE) > 0 ? TRUE : FALSE;
}

static WINAPI void tt_StartIgnoringLeaks(void)
{
    __atomic_add_fetch(&g_uia_ignore_leaks_depth, 1, __ATOMIC_ACQ_REL);
}

static WINAPI void tt_StopIgnoringLeaks(void)
{
    int32_t cur = __atomic_load_n(&g_uia_ignore_leaks_depth, __ATOMIC_ACQUIRE);
    while (cur > 0 && !__atomic_compare_exchange_n(&g_uia_ignore_leaks_depth, &cur, cur - 1,
                                                    false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
}

static WINAPI HRESULT tt_uia_DllGetActivationFactory(void *activatableClassId, void **factory)
{
    (void)activatableClassId;
    if (!factory || !tt_mem_writable(factory, sizeof(*factory))) return E_POINTER;
    *factory = nullptr;
    return (HRESULT)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI HRESULT tt_InitializeChannelBasedConnectionForProviderProxy(void *pChannel, void *pProvider, void *pReserved)
{
    (void)pReserved;
    if (!pChannel || !pProvider) return E_INVALIDARG;
    return E_NOTIMPL;
}

TT_EXPORTS("uiautomationcore", uia,
    { "DllCanUnloadNow", (void *)tt_uia_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_uia_DllGetClassObject },
    { "DllGetActivationFactory", (void *)tt_uia_DllGetActivationFactory },
    { "DllRegisterServer", (void *)tt_uia_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_uia_DllUnregisterServer },
    TT_X(InitializeChannelBasedConnectionForProviderProxy),
    TT_X(IsIgnoringLeaks),
    TT_X(StartIgnoringLeaks),
    TT_X(StopIgnoringLeaks),
    TT_X(IgnoreLeaksInCurrentlyTrackedMemory),
    TT_X(PostTestCheckForLeaks),
    TT_X(UpdateErrorLoggingCallback),
    TT_X(DockPattern_SetDockPosition),
    TT_X(ExpandCollapsePattern_Collapse),
    TT_X(ExpandCollapsePattern_Expand),
    TT_X(GridPattern_GetItem),
    TT_X(InvokePattern_Invoke),
    TT_X(ItemContainerPattern_FindItemByProperty),
    TT_X(LegacyIAccessiblePattern_DoDefaultAction),
    TT_X(LegacyIAccessiblePattern_GetIAccessible),
    TT_X(LegacyIAccessiblePattern_Select),
    TT_X(LegacyIAccessiblePattern_SetValue),
    TT_X(MultipleViewPattern_GetViewName),
    TT_X(MultipleViewPattern_SetCurrentView),
    TT_X(RangeValuePattern_SetValue),
    TT_X(ScrollItemPattern_ScrollIntoView),
    TT_X(ScrollPattern_Scroll),
    TT_X(ScrollPattern_SetScrollPercent),
    TT_X(SelectionItemPattern_AddToSelection),
    TT_X(SelectionItemPattern_RemoveFromSelection),
    TT_X(SelectionItemPattern_Select),
    TT_X(SynchronizedInputPattern_Cancel),
    TT_X(SynchronizedInputPattern_StartListening),
    TT_X(TextPattern_GetSelection),
    TT_X(TextPattern_GetVisibleRanges),
    TT_X(TextPattern_RangeFromChild),
    TT_X(TextPattern_RangeFromPoint),
    TT_X(TextPattern_get_DocumentRange),
    TT_X(TextPattern_get_SupportedTextSelection),
    TT_X(TextRange_AddToSelection),
    TT_X(TextRange_Clone),
    TT_X(TextRange_Compare),
    TT_X(TextRange_CompareEndpoints),
    TT_X(TextRange_ExpandToEnclosingUnit),
    TT_X(TextRange_FindAttribute),
    TT_X(TextRange_FindText),
    TT_X(TextRange_GetAttributeValue),
    TT_X(TextRange_GetBoundingRectangles),
    TT_X(TextRange_GetChildren),
    TT_X(TextRange_GetEnclosingElement),
    TT_X(TextRange_GetText),
    TT_X(TextRange_Move),
    TT_X(TextRange_MoveEndpointByRange),
    TT_X(TextRange_MoveEndpointByUnit),
    TT_X(TextRange_RemoveFromSelection),
    TT_X(TextRange_ScrollIntoView),
    TT_X(TextRange_Select),
    TT_X(TogglePattern_Toggle),
    TT_X(TransformPattern_Move),
    TT_X(TransformPattern_Resize),
    TT_X(TransformPattern_Rotate),
    TT_X(UiaAddEvent),
    TT_X(UiaClientsAreListening),
    TT_X(UiaDisconnectAllProviders),
    TT_X(UiaDisconnectProvider),
    TT_X(UiaEventAddWindow),
    TT_X(UiaEventRemoveWindow),
    TT_X(UiaFind),
    TT_X(UiaGetErrorDescription),
    TT_X(UiaGetPatternProvider),
    TT_X(UiaGetPropertyValue),
    TT_X(UiaGetReservedMixedAttributeValue),
    TT_X(UiaGetReservedNotSupportedValue),
    TT_X(UiaGetRootNode),
    TT_X(UiaGetRuntimeId),
    TT_X(UiaGetUpdatedCache),
    TT_X(UiaHPatternObjectFromVariant),
    TT_X(UiaHTextRangeFromVariant),
    TT_X(UiaHUiaNodeFromVariant),
    TT_X(UiaHasServerSideProvider),
    TT_X(UiaHostProviderFromHwnd),
    TT_X(UiaIAccessibleFromProvider),
    TT_X(UiaLookupId),
    TT_X(UiaNavigate),
    TT_X(UiaNodeFromFocus),
    TT_X(UiaNodeFromHandle),
    TT_X(UiaNodeFromPoint),
    TT_X(UiaNodeFromProvider),
    TT_X(UiaNodeRelease),
    TT_X(UiaPatternRelease),
    TT_X(UiaProviderForNonClient),
    TT_X(UiaProviderFromIAccessible),
    TT_X(UiaRaiseActiveTextPositionChangedEvent),
    TT_X(UiaRaiseAsyncContentLoadedEvent),
    TT_X(UiaRaiseAutomationEvent),
    TT_X(UiaRaiseAutomationPropertyChangedEvent),
    TT_X(UiaRaiseChangesEvent),
    TT_X(UiaRaiseNotificationEvent),
    TT_X(UiaRaiseStructureChangedEvent),
    TT_X(UiaRaiseTextEditTextChangedEvent),
    TT_X(UiaRegisterProviderCallback),
    TT_X(UiaRemoveEvent),
    TT_X(UiaReturnRawElementProvider),
    TT_X(UiaSetFocus),
    TT_X(UiaTextRangeRelease),
    TT_X(ValuePattern_SetValue),
    TT_X(VirtualizedItemPattern_Realize),
    TT_X(WindowPattern_Close),
    TT_X(WindowPattern_SetWindowVisualState),
    TT_X(WindowPattern_WaitForInputIdle))

void tt_uia_thread_exit(tt_thread *t)
{
    if (!t || !t->tid || !__atomic_load_n(&g_uia_winevent_ever_used, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&g_uia_hook_unhook_lock);
    pthread_mutex_lock(&g_uia_lock);
    if (g_uia_winevent_hook && g_uia_winevent_tid == (DWORD)t->tid) {
        g_uia_winevent_hook = nullptr;
        g_uia_winevent_tid = 0;
    }
    pthread_mutex_unlock(&g_uia_lock);
    pthread_mutex_unlock(&g_uia_hook_unhook_lock);
}
