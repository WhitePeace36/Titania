/*
 * msctf.dll: Windows Text Services Framework (TSF) COM server & C API.
 *
 * Implements:
 *   - Per-thread ITfThreadMgr / ITfThreadMgrEx with tear-offs for ITfSource,
 *     ITfSourceSingle, ITfKeystrokeMgr, ITfCompartmentMgr, ITfMessagePump,
 *     ITfClientId, ITfUIElementMgr.
 *   - ITfDocumentMgr (2-level context stack, Push/Pop/GetTop/GetBase/EnumContexts)
 *     and ITfContext (RequestEditSession, ITfSource, ITfCompartmentMgr).
 *   - Real GUID -> VARIANT compartment store (ITfCompartmentMgr / ITfCompartment)
 *     for both global and per-object compartments, with ITfCompartmentEventSink
 *     notifications invoked outside locks.
 *   - ITfInputProcessorProfiles / ITfInputProcessorProfileMgr backed by Titania's
 *     keyboard layout / locale state plus in-memory profile registration.
 *   - ITfCategoryMgr (categories, GUID descriptions/DWORDs, TfGuidAtom table).
 *   - ITfDisplayAttributeMgr, ITfLangBarMgr, ITfLangBarItemMgr.
 *   - Per-HWND InputScope storage (SetInputScope, SetInputScopes, SetInputScopeXML,
 *     TF_GetInputScope -> ITfInputScope).
 *   - Full C export surface and COM class registration via TT_COM_CLASS and
 *     DllGetClassObject / DllCanUnloadNow.
 */
#include "titania.h"
#include "tsf_ime_bridge.h"
#include "com.h"
#include "oleauto.h"
#include "util/oleaut_decl.h"
#include "util/box_vec.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/peek_len.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "util/utf8_span.h"
#include "util/win_id.h"
#include "util/com_cold.h"

#include <pthread.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <deque>
#include <map>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

/* COM interfaces & ABI structs live in a named namespace (external linkage) so GCC -O2
 * never assumes an interface has no external (guest PE) implementations and devirtualizes
 * guest COM callbacks to __cxa_pure_virtual. */
namespace tt_msctf {

using tt::IUnknown;

typedef DWORD TfClientId;
typedef DWORD TfEditCookie;
typedef DWORD TfGuidAtom;
typedef WORD  LANGID;
typedef HANDLE HKL_;

constexpr DWORD TF_LBI_DESC_MAXLEN_ = 32;

struct POINT_ { LONG x, y; };
struct RECT_  { LONG left, top, right, bottom; };

struct TF_LANGUAGEPROFILE_ {
    GUID   clsid;
    LANGID langid;
    GUID   catid;
    BOOL   fActive;
    GUID   guidProfile;
};

struct TF_INPUTPROCESSORPROFILE_ {
    DWORD  dwProfileType;
    LANGID langid;
    GUID   clsid;
    GUID   guidProfile;
    GUID   catid;
    HKL_   hklSubstitute;
    DWORD  dwCaps;
    HKL_   hkl;
    DWORD  dwFlags;
};

struct TF_PRESERVEDKEY_ {
    UINT uVKey;
    UINT uModifiers;
};

struct TF_LANGBARITEMINFO_ {
    GUID  clsidService;
    GUID  guidItem;
    DWORD dwStyle;
    ULONG ulSort;
    WCHAR szDescription[TF_LBI_DESC_MAXLEN_];
};

struct TF_STATUS_ {
    DWORD dwDynamicFlags;
    DWORD dwStaticFlags;
};

struct TF_SELECTIONSTYLE_ {
    int  ase;
    BOOL fInterimChar;
};

struct ITfRange_;
struct TF_SELECTION_ {
    ITfRange_        *range;
    TF_SELECTIONSTYLE_ style;
};

struct MSG_ {
    HWND  hwnd;
    UINT  message;
    WPARAM wParam;
    LPARAM lParam;
    DWORD time;
    POINT_ pt;
};

struct IClassFactory_ : IUnknown {
    virtual HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

struct IEnumGUID_ : IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, GUID *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumGUID_ **ppenum) = 0;
};

struct ITfSource_ : IUnknown {
    virtual HRESULT WINAPI AdviseSink(const GUID &riid, IUnknown *punk, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI UnadviseSink(DWORD dwCookie) = 0;
};

struct ITfSourceSingle_ : IUnknown {
    virtual HRESULT WINAPI AdviseSingleSink(TfClientId tid, const GUID &riid, IUnknown *punk) = 0;
    virtual HRESULT WINAPI UnadviseSingleSink(TfClientId tid, const GUID &riid) = 0;
};

struct ITfCompartmentEventSink_ : IUnknown {
    virtual HRESULT WINAPI OnChange(const GUID &rguid) = 0;
};

struct ITfCompartment_ : IUnknown {
    virtual HRESULT WINAPI SetValue(TfClientId tid, const VARIANT *pvarValue) = 0;
    virtual HRESULT WINAPI GetValue(VARIANT *pvarValue) = 0;
};

struct ITfCompartmentMgr_ : IUnknown {
    virtual HRESULT WINAPI GetCompartment(const GUID &rguid, ITfCompartment_ **ppcomp) = 0;
    virtual HRESULT WINAPI ClearCompartment(TfClientId tid, const GUID &rguid) = 0;
    virtual HRESULT WINAPI EnumCompartments(IEnumGUID_ **ppEnum) = 0;
};

struct ITfEditSession_ : IUnknown {
    virtual HRESULT WINAPI DoEditSession(TfEditCookie ec) = 0;
};

struct ITfDocumentMgr_;
struct ITfContext_;
struct ITfRange_;
struct IEnumTfRanges_;
struct ITfPropertyStore_;
struct ITfContextView_ : IUnknown {};
struct IEnumTfContextViews_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfContextViews_ **ret) = 0;
    virtual HRESULT WINAPI Next(ULONG count, ITfContextView_ **views, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG count) = 0;
};
struct IEnumTfRanges_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfRanges_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, ITfRange_ **ppRange, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};
struct ITfReadOnlyProperty_ : IUnknown {
    virtual HRESULT WINAPI GetType(GUID *pguid) = 0;
    virtual HRESULT WINAPI EnumRanges(TfEditCookie ec, IEnumTfRanges_ **ppEnum, ITfRange_ *pTargetRange) = 0;
    virtual HRESULT WINAPI GetValue(TfEditCookie ec, ITfRange_ *pRange, VARIANT *pvarValue) = 0;
    virtual HRESULT WINAPI GetContext(ITfContext_ **ppContext) = 0;
};
struct ITfPropertyStore_ : IUnknown {
    virtual HRESULT WINAPI GetType(GUID *pguid) = 0;
    virtual HRESULT WINAPI GetDataType(DWORD *pdwReserved) = 0;
    virtual HRESULT WINAPI GetData(VARIANT *pvarValue) = 0;
    virtual HRESULT WINAPI OnTextUpdated(DWORD dwFlags, ITfRange_ *pRangeNew, BOOL *pfAccept) = 0;
    virtual HRESULT WINAPI Shrink(ITfRange_ *pRangeNew, BOOL *pfFree) = 0;
    virtual HRESULT WINAPI Divide(ITfRange_ *pRangeThis, ITfRange_ *pRangeNew, ITfPropertyStore_ **ppPropStore) = 0;
    virtual HRESULT WINAPI Clone(ITfPropertyStore_ **ppPropStore) = 0;
    virtual HRESULT WINAPI GetPropertyRangeCreator(GUID *pclsid) = 0;
    virtual HRESULT WINAPI Serialize(void *pStream, ULONG *pcb) = 0;
};
struct ITfProperty_ : ITfReadOnlyProperty_ {
    virtual HRESULT WINAPI FindRange(TfEditCookie ec, ITfRange_ *pRange, ITfRange_ **ppRange, int aPos) = 0;
    virtual HRESULT WINAPI SetValueStore(TfEditCookie ec, ITfRange_ *pRange, ITfPropertyStore_ *pPropStore) = 0;
    virtual HRESULT WINAPI SetValue(TfEditCookie ec, ITfRange_ *pRange, const VARIANT *pvarValue) = 0;
    virtual HRESULT WINAPI Clear(TfEditCookie ec, ITfRange_ *pRange) = 0;
};
struct IEnumTfProperties_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfProperties_ **ret) = 0;
    virtual HRESULT WINAPI Next(ULONG count, ITfProperty_ **props, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG count) = 0;
};
struct ITfRangeBackup_ : IUnknown {
    virtual HRESULT WINAPI Restore(TfEditCookie ec, ITfRange_ *pRange) = 0;
};
struct ISeqStream_ : IUnknown {
    virtual HRESULT WINAPI Read(void *pv, ULONG cb, ULONG *pcbRead) = 0;
    virtual HRESULT WINAPI Write(const void *pv, ULONG cb, ULONG *pcbWritten) = 0;
};

struct ITfContext_ : IUnknown {
    virtual HRESULT WINAPI RequestEditSession(TfClientId tid, ITfEditSession_ *pes, DWORD dwFlags, HRESULT *phrSession) = 0;
    virtual HRESULT WINAPI InWriteSession(TfClientId tid, BOOL *pfWriteSession) = 0;
    virtual HRESULT WINAPI GetSelection(TfEditCookie ec, ULONG ulIndex, ULONG ulCount, TF_SELECTION_ *pSelection, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI SetSelection(TfEditCookie ec, ULONG ulCount, const TF_SELECTION_ *pSelection) = 0;
    virtual HRESULT WINAPI GetStart(TfEditCookie ec, ITfRange_ **ppStart) = 0;
    virtual HRESULT WINAPI GetEnd(TfEditCookie ec, ITfRange_ **ppEnd) = 0;
    virtual HRESULT WINAPI GetActiveView(ITfContextView_ **ppView) = 0;
    virtual HRESULT WINAPI EnumViews(IEnumTfContextViews_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetStatus(TF_STATUS_ *pdcs) = 0;
    virtual HRESULT WINAPI GetProperty(const GUID &guidProp, ITfProperty_ **ppProp) = 0;
    virtual HRESULT WINAPI GetAppProperty(const GUID &guidProp, ITfReadOnlyProperty_ **ppProp) = 0;
    virtual HRESULT WINAPI TrackProperties(const GUID **prgProp, ULONG cProp, const GUID **prgAppProp, ULONG cAppProp, ITfReadOnlyProperty_ **ppProperty) = 0;
    virtual HRESULT WINAPI EnumProperties(IEnumTfProperties_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetDocumentMgr(ITfDocumentMgr_ **ppDm) = 0;
    virtual HRESULT WINAPI CreateRangeBackup(TfEditCookie ec, ITfRange_ *pRange, ITfRangeBackup_ **ppBackup) = 0;
};

struct IEnumTfContexts_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfContexts_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, ITfContext_ **rgContext, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};

struct ITfDocumentMgr_ : IUnknown {
    virtual HRESULT WINAPI CreateContext(TfClientId tidOwner, DWORD dwFlags, IUnknown *punk, ITfContext_ **ppic, TfEditCookie *pecTextStore) = 0;
    virtual HRESULT WINAPI Push(ITfContext_ *pic) = 0;
    virtual HRESULT WINAPI Pop(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetTop(ITfContext_ **ppic) = 0;
    virtual HRESULT WINAPI GetBase(ITfContext_ **ppic) = 0;
    virtual HRESULT WINAPI EnumContexts(IEnumTfContexts_ **ppEnum) = 0;
};

struct IEnumTfDocumentMgrs_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfDocumentMgrs_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, ITfDocumentMgr_ **rgDocumentMgr, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};

struct ITfFunctionProvider_ : IUnknown {
    virtual HRESULT WINAPI GetType(GUID *pguid) = 0;
    virtual HRESULT WINAPI GetDescription(BSTR *pbstrDesc) = 0;
    virtual HRESULT WINAPI GetFunction(const GUID &rguid, const GUID &riid, IUnknown **ppunk) = 0;
};
struct ITfFunction_ : IUnknown {
    virtual HRESULT WINAPI GetDisplayName(BSTR *pbstrName) = 0;
};
struct ITfCandidateString_ : IUnknown {
    virtual HRESULT WINAPI GetString(BSTR *pbstr) = 0;
    virtual HRESULT WINAPI GetIndex(ULONG *pnIndex) = 0;
};
struct IEnumTfCandidates_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfCandidates_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, ITfCandidateString_ **ppCand, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};
struct ITfCandidateList_ : IUnknown {
    virtual HRESULT WINAPI EnumCandidates(IEnumTfCandidates_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetCandidate(ULONG nIndex, ITfCandidateString_ **ppCand) = 0;
    virtual HRESULT WINAPI GetCandidateNum(ULONG *pnCnt) = 0;
    virtual HRESULT WINAPI SetResult(ULONG nIndex, int imcr) = 0;
};
struct ITfFnReconversion_ : ITfFunction_ {
    virtual HRESULT WINAPI QueryRange(ITfRange_ *pRange, ITfRange_ **ppNewRange, BOOL *pfConvertable) = 0;
    virtual HRESULT WINAPI GetReconversion(ITfRange_ *pRange, ITfCandidateList_ **ppCandList) = 0;
    virtual HRESULT WINAPI Reconvert(ITfRange_ *pRange) = 0;
};
struct ITfEditRecord_ : IUnknown {
    virtual HRESULT WINAPI GetSelectionStatus(BOOL *pfChanged) = 0;
    virtual HRESULT WINAPI GetTextAndPropertyUpdates(DWORD dwFlags, const GUID **prgProperties, ULONG cProperties, IEnumTfRanges_ **ppEnum) = 0;
};
struct ITfTextEditSink_ : IUnknown {
    virtual HRESULT WINAPI OnEndEdit(ITfContext_ *pic, TfEditCookie ecReadOnly, ITfEditRecord_ *pEditRecord) = 0;
};
struct ITfThreadMgr_;
struct ITfTextInputProcessor_ : IUnknown {
    virtual HRESULT WINAPI Activate(ITfThreadMgr_ *ptim, TfClientId tid) = 0;
    virtual HRESULT WINAPI Deactivate() = 0;
};
struct ITfInputProcessorProfileActivationSink_ : IUnknown {
    virtual HRESULT WINAPI OnActivated(DWORD dwProfileType, LANGID langid, const GUID &clsid, const GUID &catid,
                                       const GUID &guidProfile, HKL_ hkl, DWORD dwFlags) = 0;
};
struct ITfRange_ : IUnknown {
    virtual HRESULT WINAPI GetText(TfEditCookie ec, DWORD dwFlags, WCHAR *pchText, ULONG cchMax, ULONG *pcch) = 0;
    virtual HRESULT WINAPI SetText(TfEditCookie ec, DWORD dwFlags, const WCHAR *pchText, LONG cch) = 0;
    virtual HRESULT WINAPI GetFormattedText(TfEditCookie ec, void **ppDataObject) = 0;
    virtual HRESULT WINAPI GetEmbedded(TfEditCookie ec, const GUID &rguidService, const GUID &riid, IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI InsertEmbedded(TfEditCookie ec, DWORD dwFlags, void *pDataObject) = 0;
    virtual HRESULT WINAPI ShiftStart(TfEditCookie ec, LONG cchReq, LONG *pcch, const void *pHalt) = 0;
    virtual HRESULT WINAPI ShiftEnd(TfEditCookie ec, LONG cchReq, LONG *pcch, const void *pHalt) = 0;
    virtual HRESULT WINAPI ShiftStartToRange(TfEditCookie ec, ITfRange_ *pRange, int aPos) = 0;
    virtual HRESULT WINAPI ShiftEndToRange(TfEditCookie ec, ITfRange_ *pRange, int aPos) = 0;
    virtual HRESULT WINAPI ShiftStartRegion(TfEditCookie ec, int dir, BOOL *pfNoRegion) = 0;
    virtual HRESULT WINAPI ShiftEndRegion(TfEditCookie ec, int dir, BOOL *pfNoRegion) = 0;
    virtual HRESULT WINAPI IsEmpty(TfEditCookie ec, BOOL *pfEmpty) = 0;
    virtual HRESULT WINAPI Collapse(TfEditCookie ec, int aPos) = 0;
    virtual HRESULT WINAPI IsEqualStart(TfEditCookie ec, ITfRange_ *pWith, int aPos, BOOL *pfEqual) = 0;
    virtual HRESULT WINAPI IsEqualEnd(TfEditCookie ec, ITfRange_ *pWith, int aPos, BOOL *pfEqual) = 0;
    virtual HRESULT WINAPI CompareStart(TfEditCookie ec, ITfRange_ *pWith, int aPos, LONG *plResult) = 0;
    virtual HRESULT WINAPI CompareEnd(TfEditCookie ec, ITfRange_ *pWith, int aPos, LONG *plResult) = 0;
    virtual HRESULT WINAPI AdjustForInsert(TfEditCookie ec, ULONG cchInsert, BOOL *pfInsertOk) = 0;
    virtual HRESULT WINAPI GetGravity(int *pgStart, int *pgEnd) = 0;
    virtual HRESULT WINAPI SetGravity(TfEditCookie ec, int gStart, int gEnd) = 0;
    virtual HRESULT WINAPI Clone(ITfRange_ **ppClone) = 0;
    virtual HRESULT WINAPI GetContext(ITfContext_ **ppContext) = 0;
};
struct ITfRangeACP_ : ITfRange_ {
    virtual HRESULT WINAPI GetExtent(LONG *pacpAnchor, LONG *pcch) = 0;
    virtual HRESULT WINAPI SetExtent(LONG acpAnchor, LONG cch) = 0;
};
struct IEnumTfFunctionProviders_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfFunctionProviders_ **ret) = 0;
    virtual HRESULT WINAPI Next(ULONG count, ITfFunctionProvider_ **prov, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG count) = 0;
};

struct ITfThreadMgrEventSink_ : IUnknown {
    virtual HRESULT WINAPI OnInitDocumentMgr(ITfDocumentMgr_ *pdim) = 0;
    virtual HRESULT WINAPI OnUninitDocumentMgr(ITfDocumentMgr_ *pdim) = 0;
    virtual HRESULT WINAPI OnSetFocus(ITfDocumentMgr_ *pdimFocus, ITfDocumentMgr_ *pdimPrevFocus) = 0;
    virtual HRESULT WINAPI OnPushContext(ITfContext_ *pic) = 0;
    virtual HRESULT WINAPI OnPopContext(ITfContext_ *pic) = 0;
};

struct ITfThreadMgr_ : IUnknown {
    virtual HRESULT WINAPI Activate(TfClientId *ptid) = 0;
    virtual HRESULT WINAPI Deactivate() = 0;
    virtual HRESULT WINAPI CreateDocumentMgr(ITfDocumentMgr_ **ppdim) = 0;
    virtual HRESULT WINAPI EnumDocumentMgrs(IEnumTfDocumentMgrs_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetFocus(ITfDocumentMgr_ **ppdimFocus) = 0;
    virtual HRESULT WINAPI SetFocus(ITfDocumentMgr_ *pdimFocus) = 0;
    virtual HRESULT WINAPI AssociateFocus(HWND hwnd, ITfDocumentMgr_ *pdimNew, ITfDocumentMgr_ **ppdimPrev) = 0;
    virtual HRESULT WINAPI IsThreadFocus(BOOL *pfThreadFocus) = 0;
    virtual HRESULT WINAPI GetFunctionProvider(const GUID &clsid, ITfFunctionProvider_ **ppFuncProv) = 0;
    virtual HRESULT WINAPI EnumFunctionProviders(IEnumTfFunctionProviders_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetGlobalCompartment(ITfCompartmentMgr_ **ppCompMgr) = 0;
};

struct ITfThreadMgrEx_ : ITfThreadMgr_ {
    virtual HRESULT WINAPI ActivateEx(TfClientId *id, DWORD flags) = 0;
    virtual HRESULT WINAPI GetActiveFlags(DWORD *flags) = 0;
};

struct ITfKeyEventSink_ : IUnknown {
    virtual HRESULT WINAPI OnSetFocus(BOOL fForeground) = 0;
    virtual HRESULT WINAPI OnTestKeyDown(ITfContext_ *pic, WPARAM wParam, LPARAM lParam, BOOL *pfEaten) = 0;
    virtual HRESULT WINAPI OnTestKeyUp(ITfContext_ *pic, WPARAM wParam, LPARAM lParam, BOOL *pfEaten) = 0;
    virtual HRESULT WINAPI OnKeyDown(ITfContext_ *pic, WPARAM wParam, LPARAM lParam, BOOL *pfEaten) = 0;
    virtual HRESULT WINAPI OnKeyUp(ITfContext_ *pic, WPARAM wParam, LPARAM lParam, BOOL *pfEaten) = 0;
    virtual HRESULT WINAPI OnPreservedKey(ITfContext_ *pic, const GUID &rguid, BOOL *pfEaten) = 0;
};

struct ITfKeystrokeMgr_ : IUnknown {
    virtual HRESULT WINAPI AdviseKeyEventSink(TfClientId tid, ITfKeyEventSink_ *pSink, BOOL fForeground) = 0;
    virtual HRESULT WINAPI UnadviseKeyEventSink(TfClientId tid) = 0;
    virtual HRESULT WINAPI GetForeground(GUID *pclsid) = 0;
    virtual HRESULT WINAPI TestKeyDown(WPARAM wParam, LPARAM lParam, BOOL *pfEaten) = 0;
    virtual HRESULT WINAPI TestKeyUp(WPARAM wParam, LPARAM lParam, BOOL *pfEaten) = 0;
    virtual HRESULT WINAPI KeyDown(WPARAM wParam, LPARAM lParam, BOOL *pfEaten) = 0;
    virtual HRESULT WINAPI KeyUp(WPARAM wParam, LPARAM lParam, BOOL *pfEaten) = 0;
    virtual HRESULT WINAPI GetPreservedKey(ITfContext_ *pic, const TF_PRESERVEDKEY_ *pprekey, GUID *pguid) = 0;
    virtual HRESULT WINAPI IsPreservedKey(const GUID &rguid, const TF_PRESERVEDKEY_ *pprekey, BOOL *pfRegistered) = 0;
    virtual HRESULT WINAPI PreserveKey(TfClientId tid, const GUID &rguid, const TF_PRESERVEDKEY_ *prekey, const WCHAR *pchDesc, ULONG cchDesc) = 0;
    virtual HRESULT WINAPI UnpreserveKey(const GUID &rguid, const TF_PRESERVEDKEY_ *pprekey) = 0;
    virtual HRESULT WINAPI SetPreservedKeyDescription(const GUID &rguid, const WCHAR *pchDesc, ULONG cchDesc) = 0;
    virtual HRESULT WINAPI GetPreservedKeyDescription(const GUID &rguid, BSTR *pbstrDesc) = 0;
    virtual HRESULT WINAPI SimulatePreservedKey(ITfContext_ *pic, const GUID &rguid, BOOL *pfEaten) = 0;
};

struct ITfMessagePump_ : IUnknown {
    virtual HRESULT WINAPI PeekMessageA(MSG_ *pMsg, HWND hwnd, UINT minM, UINT maxM, UINT removeM, BOOL *pfResult) = 0;
    virtual HRESULT WINAPI GetMessageA(MSG_ *pMsg, HWND hwnd, UINT minM, UINT maxM, BOOL *pfResult) = 0;
    virtual HRESULT WINAPI PeekMessageW(MSG_ *pMsg, HWND hwnd, UINT minM, UINT maxM, UINT removeM, BOOL *pfResult) = 0;
    virtual HRESULT WINAPI GetMessageW(MSG_ *pMsg, HWND hwnd, UINT minM, UINT maxM, BOOL *pfResult) = 0;
};

struct ITfClientId_ : IUnknown {
    virtual HRESULT WINAPI GetClientId(const GUID &rclsid, TfClientId *ptid) = 0;
};

struct ITfUIElement_ : IUnknown {};
struct IEnumTfUIElements_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfUIElements_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG count, ITfUIElement_ **elem, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG count) = 0;
};

struct ITfUIElementMgr_ : IUnknown {
    virtual HRESULT WINAPI BeginUIElement(ITfUIElement_ *element, BOOL *show, DWORD *id) = 0;
    virtual HRESULT WINAPI UpdateUIElement(DWORD id) = 0;
    virtual HRESULT WINAPI EndUIElement(DWORD id) = 0;
    virtual HRESULT WINAPI GetUIElement(DWORD id, ITfUIElement_ **element) = 0;
    virtual HRESULT WINAPI EnumUIElements(IEnumTfUIElements_ **enum_elements) = 0;
};

struct IEnumTfLanguageProfiles_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfLanguageProfiles_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, TF_LANGUAGEPROFILE_ *pProfile, ULONG *pcFetch) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};

struct IEnumTfInputProcessorProfiles_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfInputProcessorProfiles_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, TF_INPUTPROCESSORPROFILE_ *pProfile, ULONG *pcFetch) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};

struct ITfInputProcessorProfiles_ : IUnknown {
    virtual HRESULT WINAPI Register(const GUID &rclsid) = 0;
    virtual HRESULT WINAPI Unregister(const GUID &rclsid) = 0;
    virtual HRESULT WINAPI AddLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile, const WCHAR *pchDesc, ULONG cchDesc, const WCHAR *pchIconFile, ULONG cchFile, ULONG uIconIndex) = 0;
    virtual HRESULT WINAPI RemoveLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile) = 0;
    virtual HRESULT WINAPI EnumInputProcessorInfo(IEnumGUID_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetDefaultLanguageProfile(LANGID langid, const GUID &catid, GUID *pclsid, GUID *pguidProfile) = 0;
    virtual HRESULT WINAPI SetDefaultLanguageProfile(LANGID langid, const GUID &rclsid, const GUID &guidProfiles) = 0;
    virtual HRESULT WINAPI ActivateLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfiles) = 0;
    virtual HRESULT WINAPI GetActiveLanguageProfile(const GUID &rclsid, LANGID *plangid, GUID *pguidProfile) = 0;
    virtual HRESULT WINAPI GetLanguageProfileDescription(const GUID &rclsid, LANGID langid, const GUID &guidProfile, BSTR *pbstrProfile) = 0;
    virtual HRESULT WINAPI GetCurrentLanguage(LANGID *plangid) = 0;
    virtual HRESULT WINAPI ChangeCurrentLanguage(LANGID langid) = 0;
    virtual HRESULT WINAPI GetLanguageList(LANGID **ppLangId, ULONG *pulCount) = 0;
    virtual HRESULT WINAPI EnumLanguageProfiles(LANGID langid, IEnumTfLanguageProfiles_ **ppEnum) = 0;
    virtual HRESULT WINAPI EnableLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile, BOOL fEnable) = 0;
    virtual HRESULT WINAPI IsEnabledLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile, BOOL *pfEnable) = 0;
    virtual HRESULT WINAPI EnableLanguageProfileByDefault(const GUID &rclsid, LANGID langid, const GUID &guidProfile, BOOL fEnable) = 0;
    virtual HRESULT WINAPI SubstituteKeyboardLayout(const GUID &rclsid, LANGID langid, const GUID &guidProfile, HKL_ hKL) = 0;
};

struct ITfInputProcessorProfileMgr_ : IUnknown {
    virtual HRESULT WINAPI ActivateProfile(DWORD dwProfileType, LANGID langid, const GUID &clsid, const GUID &guidProfile, HKL_ hkl, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI DeactivateProfile(DWORD dwProfileType, LANGID langid, const GUID &clsid, const GUID &guidProfile, HKL_ hkl, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetProfile(DWORD dwProfileType, LANGID langid, const GUID &clsid, const GUID &guidProfile, HKL_ hkl, TF_INPUTPROCESSORPROFILE_ *pProfile) = 0;
    virtual HRESULT WINAPI EnumProfiles(LANGID langid, IEnumTfInputProcessorProfiles_ **ppEnum) = 0;
    virtual HRESULT WINAPI ReleaseInputProcessor(const GUID &rclsid, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI RegisterProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile, const WCHAR *pchDesc, ULONG cchDesc, const WCHAR *pchIconFile, ULONG cchFile, ULONG uIconIndex, HKL_ hklsubstitute, DWORD dwPreferredLayout, BOOL bEnabledByDefault, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI UnregisterProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetActiveProfile(const GUID &catid, TF_INPUTPROCESSORPROFILE_ *pProfile) = 0;
};

struct ITfCategoryMgr_ : IUnknown {
    virtual HRESULT WINAPI RegisterCategory(const GUID &rclsid, const GUID &rcatid, const GUID &rguid) = 0;
    virtual HRESULT WINAPI UnregisterCategory(const GUID &rclsid, const GUID &rcatid, const GUID &rguid) = 0;
    virtual HRESULT WINAPI EnumCategoriesInItem(const GUID &rguid, IEnumGUID_ **ppEnum) = 0;
    virtual HRESULT WINAPI EnumItemsInCategory(const GUID &rcatid, IEnumGUID_ **ppEnum) = 0;
    virtual HRESULT WINAPI FindClosestCategory(const GUID &rguid, GUID *pcatid, const GUID **ppcatidList, ULONG ulCount) = 0;
    virtual HRESULT WINAPI RegisterGUIDDescription(const GUID &rclsid, const GUID &rguid, const WCHAR *pchDesc, ULONG cch) = 0;
    virtual HRESULT WINAPI UnregisterGUIDDescription(const GUID &rclsid, const GUID &rguid) = 0;
    virtual HRESULT WINAPI GetGUIDDescription(const GUID &rguid, BSTR *pbstrDesc) = 0;
    virtual HRESULT WINAPI RegisterGUIDDWORD(const GUID &rclsid, const GUID &rguid, DWORD dw) = 0;
    virtual HRESULT WINAPI UnregisterGUIDDWORD(const GUID &rclsid, const GUID &rguid) = 0;
    virtual HRESULT WINAPI GetGUIDDWORD(const GUID &rguid, DWORD *pdw) = 0;
    virtual HRESULT WINAPI RegisterGUID(const GUID &rguid, TfGuidAtom *pguidatom) = 0;
    virtual HRESULT WINAPI GetGUID(TfGuidAtom guidatom, GUID *pguid) = 0;
    virtual HRESULT WINAPI IsEqualTfGuidAtom(TfGuidAtom guidatom, const GUID &rguid, BOOL *pfEqual) = 0;
};

struct ITfDisplayAttributeInfo_ : IUnknown {};
struct IEnumTfDisplayAttributeInfo_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfDisplayAttributeInfo_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, ITfDisplayAttributeInfo_ **rgInfo, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};

struct ITfDisplayAttributeMgr_ : IUnknown {
    virtual HRESULT WINAPI OnUpdateInfo() = 0;
    virtual HRESULT WINAPI EnumDisplayAttributeInfo(IEnumTfDisplayAttributeInfo_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetDisplayAttributeInfo(const GUID &guid, ITfDisplayAttributeInfo_ **ppInfo, GUID *pclsidOwner) = 0;
};

struct ITfLangBarItem_ : IUnknown {
    virtual HRESULT WINAPI GetInfo(TF_LANGBARITEMINFO_ *pInfo) = 0;
    virtual HRESULT WINAPI GetStatus(DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI Show(BOOL fShow) = 0;
    virtual HRESULT WINAPI GetTooltipString(BSTR *pbstrToolTip) = 0;
};

struct IEnumTfLangBarItems_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumTfLangBarItems_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, ITfLangBarItem_ **ppItem, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};

struct ITfLangBarItemSink_ : IUnknown {
    virtual HRESULT WINAPI OnUpdate(DWORD dwFlags) = 0;
};

struct ITfLangBarItemMgr_ : IUnknown {
    virtual HRESULT WINAPI EnumItems(IEnumTfLangBarItems_ **ppEnum) = 0;
    virtual HRESULT WINAPI GetItem(const GUID &rguid, ITfLangBarItem_ **ppItem) = 0;
    virtual HRESULT WINAPI AddItem(ITfLangBarItem_ *punk) = 0;
    virtual HRESULT WINAPI RemoveItem(ITfLangBarItem_ *punk) = 0;
    virtual HRESULT WINAPI AdviseItemSink(ITfLangBarItemSink_ *punk, DWORD *pdwCookie, const GUID &rguidItem) = 0;
    virtual HRESULT WINAPI UnadviseItemSink(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI GetItemFloatingRect(DWORD dwThreadId, const GUID &rguid, RECT_ *prc) = 0;
    virtual HRESULT WINAPI GetItemsStatus(ULONG ulCount, const GUID *prgguid, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI GetItemNum(ULONG *pulCount) = 0;
    virtual HRESULT WINAPI GetItems(ULONG ulCount, ITfLangBarItem_ **ppItem, TF_LANGBARITEMINFO_ *pInfo, DWORD *pdwStatus, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI AdviseItemsSink(ULONG ulCount, ITfLangBarItemSink_ **ppunk, const GUID *pguidItem, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI UnadviseItemsSink(ULONG ulCount, DWORD *pdwCookie) = 0;
};

struct ITfLangBarEventSink_ : IUnknown {};
struct ITfLangBarMgr_ : IUnknown {
    virtual HRESULT WINAPI AdviseEventSink(ITfLangBarEventSink_ *pSink, HWND hwnd, DWORD dwflags, DWORD *pdwCookie) = 0;
    virtual HRESULT WINAPI UnAdviseEventSink(DWORD dwCookie) = 0;
    virtual HRESULT WINAPI GetThreadMarshalInterface(DWORD dwThreadId, DWORD dwType, const GUID &riid, IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI GetThreadLangBarItemMgr(DWORD dwThreadId, ITfLangBarItemMgr_ **pplbie, DWORD *pdwThreadid) = 0;
    virtual HRESULT WINAPI GetInputProcessorProfiles(DWORD dwThreadId, ITfInputProcessorProfiles_ **ppaip, DWORD *pdwThreadid) = 0;
    virtual HRESULT WINAPI RestoreLastFocus(DWORD *dwThreadId, BOOL fPrev) = 0;
    virtual HRESULT WINAPI SetModalInput(ITfLangBarEventSink_ *pSink, DWORD dwThreadId, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI ShowFloating(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI GetShowFloatingStatus(DWORD *pdwFlags) = 0;
};

struct ITfInputScope_ : IUnknown {
    virtual HRESULT WINAPI GetInputScopes(DWORD **pprgInputScopes, UINT *pcCount) = 0;
    virtual HRESULT WINAPI GetPhrase(BSTR **ppbstrPhrases, UINT *pcCount) = 0;
    virtual HRESULT WINAPI GetRegularExpression(BSTR *pbstrRegExp) = 0;
    virtual HRESULT WINAPI GetSRGS(BSTR *pbstrSRGS) = 0;
    virtual HRESULT WINAPI GetXML(BSTR *pbstrXML) = 0;
};

struct ITfCompositionView_ : IUnknown {
    virtual HRESULT WINAPI GetOwnerClsid(GUID *pclsid) = 0;
    virtual HRESULT WINAPI GetRange(ITfRange_ **ppRange) = 0;
};

struct ITfComposition_ : IUnknown {
    virtual HRESULT WINAPI GetRange(ITfRange_ **ppRange) = 0;
    virtual HRESULT WINAPI ShiftStart(TfEditCookie ecWrite, ITfRange_ *pNewStart) = 0;
    virtual HRESULT WINAPI ShiftEnd(TfEditCookie ecWrite, ITfRange_ *pNewEnd) = 0;
    virtual HRESULT WINAPI EndComposition(TfEditCookie ecWrite) = 0;
};

struct ITfCompositionSink_ : IUnknown {
    virtual HRESULT WINAPI OnCompositionTerminated(TfEditCookie ecWrite, ITfComposition_ *pComposition) = 0;
};

struct ITfContextOwnerCompositionSink_ : IUnknown {
    virtual HRESULT WINAPI OnStartComposition(ITfCompositionView_ *pComposition, BOOL *pfOk) = 0;
    virtual HRESULT WINAPI OnUpdateComposition(ITfCompositionView_ *pComposition, ITfRange_ *pRangeNew) = 0;
    virtual HRESULT WINAPI OnEndComposition(ITfCompositionView_ *pComposition) = 0;
};

struct IEnumITfCompositionView_ : IUnknown {
    virtual HRESULT WINAPI Clone(IEnumITfCompositionView_ **ppEnum) = 0;
    virtual HRESULT WINAPI Next(ULONG ulCount, ITfCompositionView_ **rgCompositionView, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Skip(ULONG ulCount) = 0;
};

struct ITfContextComposition_ : IUnknown {
    virtual HRESULT WINAPI StartComposition(TfEditCookie ecWrite, ITfRange_ *pCompositionRange, ITfCompositionSink_ *pSink, ITfComposition_ **ppComposition) = 0;
    virtual HRESULT WINAPI EnumCompositions(IEnumITfCompositionView_ **ppEnum) = 0;
    virtual HRESULT WINAPI FindComposition(TfEditCookie ecRead, ITfRange_ *pTestRange, IEnumITfCompositionView_ **ppEnum) = 0;
    virtual HRESULT WINAPI TakeOwnership(TfEditCookie ecWrite, ITfCompositionView_ *pComposition, ITfCompositionSink_ *pSink, ITfComposition_ **ppComposition) = 0;
};

struct ITfContextOwnerCompositionServices_ : ITfContextComposition_ {
    virtual HRESULT WINAPI TerminateComposition(ITfCompositionView_ *pComposition) = 0;
};

struct TF_PERSISTENT_PROPERTY_HEADER_ACP_ {
    GUID  guidType;
    LONG  ichStart;
    LONG  cch;
    ULONG cb;
    DWORD dwPrivate;
    GUID  clsidTIP;
};
struct ITfPersistentPropertyLoaderACP_ : IUnknown {
    virtual HRESULT WINAPI LoadProperty(const TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void **ppStream) = 0;
};
struct ITfRangeACP_;

struct ITfContextOwnerServices_ : IUnknown {
    virtual HRESULT WINAPI OnLayoutChange() = 0;
    virtual HRESULT WINAPI OnStatusChange(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI OnAttributeChange(const GUID &rguidAttribute) = 0;
    virtual HRESULT WINAPI Serialize(ITfProperty_ *pProp, ITfRange_ *pRange, TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream) = 0;
    virtual HRESULT WINAPI Unserialize(ITfProperty_ *pProp, const TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream, ITfPersistentPropertyLoaderACP_ *pLoader) = 0;
    virtual HRESULT WINAPI ForceLoadProperty(ITfProperty_ *pProp) = 0;
    virtual HRESULT WINAPI CreateRange(LONG acpStart, LONG acpEnd, ITfRangeACP_ **ppRange) = 0;
};

struct ITfInsertAtSelection_ : IUnknown {
    virtual HRESULT WINAPI InsertTextAtSelection(TfEditCookie ec, DWORD dwFlags, const WCHAR *pchText, LONG cch, ITfRange_ **ppRange) = 0;
    virtual HRESULT WINAPI InsertEmbeddedAtSelection(TfEditCookie ec, DWORD dwFlags, void *pDataObject, ITfRange_ **ppRange) = 0;
};

struct TS_STATUS_ {
    DWORD dwDynamicFlags;
    DWORD dwStaticFlags;
};
struct TS_TEXTCHANGE_ {
    LONG acpStart;
    LONG acpOldEnd;
    LONG acpNewEnd;
};
struct TS_SELECTIONSTYLE_ {
    int  ase;
    BOOL fInterimChar;
};
struct TS_SELECTION_ACP_ {
    LONG acpStart;
    LONG acpEnd;
    TS_SELECTIONSTYLE_ style;
};
struct TS_RUNINFO_ {
    ULONG uCount;
    DWORD type; /* TS_RT_PLAIN = 0, TS_RT_HIDDEN = 1, TS_RT_OPAQUE = 2 */
};
static_assert(sizeof(TS_RUNINFO_) == 8);
struct TS_ATTRVAL_;

struct ITextStoreACPServices_ : IUnknown {
    virtual HRESULT WINAPI Serialize(ITfProperty_ *pProp, ITfRange_ *pRange, TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream) = 0;
    virtual HRESULT WINAPI Unserialize(ITfProperty_ *pProp, const TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream, ITfPersistentPropertyLoaderACP_ *pLoader) = 0;
    virtual HRESULT WINAPI ForceLoadProperty(ITfProperty_ *pProp) = 0;
    virtual HRESULT WINAPI CreateRange(LONG acpStart, LONG acpEnd, ITfRangeACP_ **ppRange) = 0;
};

struct ITextStoreACPSink_ : IUnknown {
    virtual HRESULT WINAPI OnTextChange(DWORD dwFlags, const TS_TEXTCHANGE_ *pChange) = 0;
    virtual HRESULT WINAPI OnSelectionChange() = 0;
    virtual HRESULT WINAPI OnLayoutChange(DWORD lcode, DWORD vcView) = 0;
    virtual HRESULT WINAPI OnStatusChange(DWORD dwFlags) = 0;
    virtual HRESULT WINAPI OnAttrsChange(LONG acpStart, LONG acpEnd, ULONG cAttrs, const GUID *paAttrs) = 0;
    virtual HRESULT WINAPI OnLockGranted(DWORD dwLockFlags) = 0;
    virtual HRESULT WINAPI OnStartEditTransaction() = 0;
    virtual HRESULT WINAPI OnEndEditTransaction() = 0;
};

struct ITextStoreACP_ : IUnknown {
    virtual HRESULT WINAPI AdviseSink(const GUID &riid, IUnknown *punk, DWORD dwMask) = 0;
    virtual HRESULT WINAPI UnadviseSink(IUnknown *punk) = 0;
    virtual HRESULT WINAPI RequestLock(DWORD dwLockFlags, HRESULT *phrSession) = 0;
    virtual HRESULT WINAPI GetStatus(TS_STATUS_ *pdcs) = 0;
    virtual HRESULT WINAPI QueryInsert(LONG acpTestStart, LONG acpTestEnd, ULONG cch, LONG *pacpResultStart, LONG *pacpResultEnd) = 0;
    virtual HRESULT WINAPI GetSelection(ULONG ulIndex, ULONG ulCount, TS_SELECTION_ACP_ *pSelection, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI SetSelection(ULONG ulCount, const TS_SELECTION_ACP_ *pSelection) = 0;
    virtual HRESULT WINAPI GetText(LONG acpStart, LONG acpEnd, WCHAR *pchPlain, ULONG cchPlainReq, ULONG *pcchPlainRet, TS_RUNINFO_ *prgRunInfo, ULONG cRunInfoReq, ULONG *pcRunInfoRet, LONG *pacpNext) = 0;
    virtual HRESULT WINAPI SetText(DWORD dwFlags, LONG acpStart, LONG acpEnd, const WCHAR *pchText, ULONG cch, TS_TEXTCHANGE_ *pChange) = 0;
    virtual HRESULT WINAPI GetFormattedText(LONG acpStart, LONG acpEnd, void **ppDataObject) = 0;
    virtual HRESULT WINAPI GetEmbedded(LONG acpPos, const GUID &rguidService, const GUID &riid, IUnknown **ppunk) = 0;
    virtual HRESULT WINAPI QueryInsertEmbedded(const GUID *pguidService, const void *pFormatEtc, BOOL *pfInsertable) = 0;
    virtual HRESULT WINAPI InsertEmbedded(DWORD dwFlags, LONG acpStart, LONG acpEnd, void *pDataObject, TS_TEXTCHANGE_ *pChange) = 0;
    virtual HRESULT WINAPI InsertTextAtSelection(DWORD dwFlags, const WCHAR *pchText, ULONG cch, LONG *pacpStart, LONG *pacpEnd, TS_TEXTCHANGE_ *pChange) = 0;
    virtual HRESULT WINAPI InsertEmbeddedAtSelection(DWORD dwFlags, void *pDataObject, LONG *pacpStart, LONG *pacpEnd, TS_TEXTCHANGE_ *pChange) = 0;
    virtual HRESULT WINAPI RequestSupportedAttrs(DWORD dwFlags, ULONG cFilterAttrs, const GUID *paFilterAttrs) = 0;
    virtual HRESULT WINAPI RequestAttrsAtPosition(LONG acpPos, ULONG cFilterAttrs, const GUID *paFilterAttrs, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI RequestAttrsTransitioningAtPosition(LONG acpPos, ULONG cFilterAttrs, const GUID *paFilterAttrs, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI FindNextAttrTransition(LONG acpStart, LONG acpHalt, ULONG cFilterAttrs, const GUID *paFilterAttrs, DWORD dwFlags, LONG *pacpNext, BOOL *pfFound, LONG *plFoundOffset) = 0;
    virtual HRESULT WINAPI RetrieveRequestedAttrs(ULONG ulCount, TS_ATTRVAL_ *paAttrVals, ULONG *pcFetched) = 0;
    virtual HRESULT WINAPI GetEndACP(LONG *pacp) = 0;
    virtual HRESULT WINAPI GetActiveView(DWORD *pvcView) = 0;
    virtual HRESULT WINAPI GetACPFromPoint(DWORD vcView, const POINT_ *ptScreen, DWORD dwFlags, LONG *pacp) = 0;
    virtual HRESULT WINAPI GetTextExt(DWORD vcView, LONG acpStart, LONG acpEnd, RECT_ *prc, BOOL *pfClipped) = 0;
    virtual HRESULT WINAPI GetScreenExt(DWORD vcView, RECT_ *prc) = 0;
    virtual HRESULT WINAPI GetWnd(DWORD vcView, HWND *phwnd) = 0;
};

} // namespace tt_msctf

using namespace tt_msctf;

namespace {

/* ================================================================== Constants & GUIDs */

constexpr HRESULT TF_E_STACKFULL_    = (HRESULT)0x80040501UL;
constexpr HRESULT TF_E_NOPROVIDER_   = (HRESULT)0x80040503UL;
constexpr HRESULT TF_E_ALREADY_EXISTS_ = (HRESULT)0x80040506UL;
constexpr HRESULT TF_E_EMPTYCONTEXT_ = (HRESULT)0x80040509UL;
constexpr HRESULT TF_E_NOLOCK_       = (HRESULT)0x80040201UL;
constexpr HRESULT TF_E_NOOBJECT_     = (HRESULT)0x80040202UL;
constexpr HRESULT TF_E_NOINTERFACE_  = (HRESULT)0x80040204UL;
constexpr HRESULT TF_E_NOLAYOUT_     = (HRESULT)0x80040206UL;
constexpr HRESULT TS_E_READONLY_     = (HRESULT)0x80040209UL;
constexpr HRESULT TS_S_ASYNC_        = (HRESULT)0x00040300UL;
constexpr HRESULT REGDB_E_IIDNOTREG_ = (HRESULT)0x80040155UL;
constexpr HRESULT E_UNEXPECTED_      = (HRESULT)0x8000FFFFUL;
constexpr HRESULT E_ACCESSDENIED_    = (HRESULT)0x80070005UL;
constexpr HRESULT CLASS_E_CLASSNOTAVAILABLE_ = (HRESULT)0x80040111UL;
constexpr HRESULT CONNECT_E_NOCONNECTION_    = (HRESULT)0x80040200UL;
constexpr HRESULT CONNECT_E_ADVISELIMIT_     = (HRESULT)0x80040201UL;

constexpr DWORD TF_INVALID_COOKIE_ = 0xFFFFFFFFu;
constexpr DWORD TF_POPF_ALL_       = 0x00000001u;
constexpr DWORD TF_TMF_ACTIVATED_  = 0x80000000u;
constexpr DWORD TF_PROFILETYPE_INPUTPROCESSOR_ = 0x0001u;
constexpr DWORD TF_PROFILETYPE_KEYBOARDLAYOUT_ = 0x0002u;
constexpr DWORD TF_IPP_FLAG_ACTIVE_            = 0x0001u;
constexpr DWORD TF_IPP_FLAG_ENABLED_           = 0x0002u;
constexpr DWORD TF_IPSINK_FLAG_ACTIVE_         = 0x0001u;
constexpr DWORD TS_AS_ALL_SINKS_               = 0x001Fu;
constexpr DWORD TS_SD_READONLY_                = 0x0001u;
constexpr DWORD TS_LF_SYNC_                    = 0x0001u;
constexpr DWORD TS_LF_READ_                    = 0x0002u;
constexpr DWORD TS_LF_READWRITE_               = 0x0006u;

/* CLSIDs */
TT_GUID(CLSID_TF_ThreadMgr_,               0x529a9e6b, 0x6587, 0x4f23, 0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50);
TT_GUID(CLSID_TF_InputProcessorProfiles_,  0x33c53a50, 0xf456, 0x4884, 0xb0, 0x49, 0x85, 0xfd, 0x64, 0x3e, 0xcf, 0xed);
TT_GUID(CLSID_TF_CategoryMgr_,             0xa4b544a1, 0x438d, 0x4b41, 0x93, 0x25, 0x86, 0x95, 0x23, 0xe2, 0xd6, 0xc7);
TT_GUID(CLSID_TF_LangBarMgr_,              0xebb08c45, 0x6c4a, 0x4fdc, 0xae, 0x53, 0x4e, 0xb8, 0xc4, 0xc7, 0xdb, 0x8e);
TT_GUID(CLSID_TF_DisplayAttributeMgr_,     0x3ce74de4, 0x53d3, 0x4d74, 0x8b, 0x83, 0x43, 0x1b, 0x38, 0x28, 0xba, 0x53);
TT_GUID(CLSID_TF_LangBarItemMgr_,          0xb9931692, 0xa2b3, 0x4fab, 0xbf, 0x33, 0x9e, 0xc6, 0xf9, 0xfb, 0x96, 0xac);

/* IIDs */
TT_GUID(IID_IEnumGUID_,                        0x0002e000, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITfThreadMgr_,                     0xaa80e801, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfThreadMgrEx_,                   0x3e90ade3, 0x7594, 0x4cb0, 0xbb, 0x58, 0x69, 0x62, 0x8f, 0x5f, 0x45, 0x8c);
TT_GUID(IID_ITfDocumentMgr_,                   0xaa80e7f4, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfContext_,                       0xaa80e7fd, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfSource_,                        0x4ea48a35, 0x60ae, 0x446f, 0x8f, 0xd6, 0xe6, 0xa8, 0xd8, 0x24, 0x59, 0xf7);
TT_GUID(IID_ITfSourceSingle_,                  0x73131f9c, 0x56a9, 0x49dd, 0xb0, 0xee, 0xd0, 0x46, 0x63, 0x3f, 0x75, 0x28);
TT_GUID(IID_ITfKeystrokeMgr_,                  0xaa80e7f0, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfKeyEventSink_,                  0xaa80e7f5, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfCompartment_,                   0xbb08f7a9, 0x607a, 0x4384, 0x86, 0x23, 0x05, 0x68, 0x92, 0xb6, 0x43, 0x71);
TT_GUID(IID_ITfCompartmentMgr_,                0x7dcf57ac, 0x18ad, 0x438b, 0x82, 0x4d, 0x97, 0x9b, 0xff, 0xb7, 0x4b, 0x7c);
TT_GUID(IID_ITfCompartmentEventSink_,          0x743abd5f, 0xf26d, 0x48df, 0x8c, 0xc5, 0x23, 0x84, 0x92, 0x41, 0x9b, 0x64);
TT_GUID(IID_ITfThreadMgrEventSink_,            0xaa80e80e, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfInputProcessorProfiles_,        0x1f02b6c5, 0x7842, 0x4ee6, 0x8a, 0x0b, 0x9a, 0x24, 0x18, 0x3a, 0x95, 0xca);
TT_GUID(IID_ITfInputProcessorProfileMgr_,      0x71c6e74c, 0x0f28, 0x11d8, 0xa8, 0x2a, 0x00, 0x06, 0x5b, 0x84, 0x43, 0x5c);
TT_GUID(IID_IEnumTfInputProcessorProfiles_,    0x71c6e74d, 0x0f28, 0x11d8, 0xa8, 0x2a, 0x00, 0x06, 0x5b, 0x84, 0x43, 0x5c);
TT_GUID(IID_IEnumTfLanguageProfiles_,          0x3d61bf11, 0xac5f, 0x42c8, 0xa4, 0xcb, 0x93, 0x1b, 0xcc, 0x28, 0xc7, 0x44);
TT_GUID(IID_ITfCategoryMgr_,                   0xc3acefb5, 0xf69d, 0x4905, 0x93, 0x8f, 0xfc, 0xad, 0xcf, 0x4b, 0xe8, 0x30);
TT_GUID(IID_ITfDisplayAttributeMgr_,           0x8ded7393, 0x5db1, 0x475c, 0x9e, 0x71, 0xa3, 0x91, 0x11, 0xb0, 0xff, 0x67);
TT_GUID(IID_IEnumTfDisplayAttributeInfo_,      0x7cef04d7, 0xcb75, 0x4e80, 0xa7, 0xab, 0x5f, 0x5b, 0xc7, 0xd3, 0x32, 0xde);
TT_GUID(IID_ITfLangBarMgr_,                    0x87955690, 0xe627, 0x11d2, 0x8d, 0xdb, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(IID_ITfLangBarItemMgr_,                0xba468c55, 0x9956, 0x4fb1, 0xa5, 0x9d, 0x52, 0xa7, 0xdd, 0x7c, 0xc6, 0xaa);
TT_GUID(IID_IEnumTfLangBarItems_,              0x583f34d0, 0xde25, 0x11d2, 0xaf, 0xdd, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(IID_IEnumTfDocumentMgrs_,              0xaa80e808, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_IEnumTfContexts_,                  0x8f1a7ea6, 0x1654, 0x4502, 0xa8, 0x6e, 0xb2, 0x90, 0x23, 0x44, 0xd5, 0x07);
TT_GUID(IID_IEnumTfFunctionProviders_,         0xe4b24db0, 0x0990, 0x11d3, 0x8d, 0xf0, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(IID_IEnumTfContextViews_,              0xf0c0f8dd, 0xcf38, 0x44e1, 0xbb, 0x0f, 0x68, 0xcf, 0x0d, 0x55, 0x1c, 0x78);
TT_GUID(IID_IEnumTfProperties_,                0x19188cb0, 0xaca9, 0x11d2, 0xaf, 0xc5, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(IID_ITfMessagePump_,                   0x8f1b8ad8, 0x0b6b, 0x4874, 0x90, 0xc5, 0xbd, 0x76, 0x01, 0x1e, 0x8f, 0x7c);
TT_GUID(IID_ITfClientId_,                      0xd60a7b49, 0x1b9f, 0x4be2, 0xb7, 0x02, 0x47, 0xe9, 0xdc, 0x05, 0xde, 0xc3);
TT_GUID(IID_ITfUIElementMgr_,                  0xea1ea135, 0x19df, 0x11d7, 0xa6, 0xd2, 0x00, 0x06, 0x5b, 0x84, 0x43, 0x5c);
TT_GUID(IID_IEnumTfUIElements_,                0x887aa91e, 0xacba, 0x4931, 0x84, 0xda, 0x3c, 0x52, 0x08, 0xcf, 0x54, 0x3f);
TT_GUID(IID_ITfInputScope_,                    0xfde1eaee, 0x6924, 0x4cdf, 0x91, 0xe7, 0xda, 0x38, 0xcf, 0xf5, 0x55, 0x9d);
TT_GUID(IID_IEnumITfCompositionView_,          0x5efd22ba, 0x7838, 0x46cb, 0x88, 0xe2, 0xca, 0xdb, 0x14, 0x12, 0x4f, 0x8f);
TT_GUID(IID_ITfContextComposition_,            0xd40c8aae, 0xac92, 0x4fc7, 0x9a, 0x11, 0x0e, 0xe0, 0xe2, 0x3a, 0xa3, 0x9b);
TT_GUID(IID_ITfContextOwnerCompositionServices_, 0x86462810, 0x593b, 0x4916, 0x97, 0x64, 0x19, 0xc0, 0x8e, 0x9c, 0xe1, 0x10);
TT_GUID(IID_ITfContextOwnerCompositionSink_,   0x5f20aa40, 0xb57a, 0x4f34, 0x96, 0xab, 0x35, 0x76, 0xf3, 0x77, 0xcc, 0x79);
TT_GUID(IID_ITfEditSession_,                   0xaa80e803, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfContextOwnerServices_,          0xb23eb630, 0x3e1c, 0x11d3, 0xa7, 0x45, 0x00, 0x50, 0x04, 0x0a, 0xb4, 0x07);
TT_GUID(IID_ITfInsertAtSelection_,             0x55ce16ba, 0x3014, 0x41c1, 0x9c, 0xeb, 0xfa, 0xde, 0x14, 0x46, 0xac, 0x6c);
TT_GUID(IID_ITextStoreACP_,                    0x28888fe3, 0xc2a0, 0x483a, 0xa3, 0xea, 0x8c, 0xb1, 0xce, 0x51, 0xff, 0x3d);
TT_GUID(IID_ITextStoreACP2_,                   0xf86ad89f, 0x5fe4, 0x4b8d, 0xbb, 0x9f, 0xef, 0x37, 0x97, 0xa8, 0x4f, 0x1f);
TT_GUID(IID_ITextStoreACPSink_,                0x22d44c94, 0xa419, 0x4542, 0xa2, 0x72, 0xae, 0x26, 0x09, 0x3e, 0xce, 0xcf);
TT_GUID(IID_ITextStoreACPServices_,            0xaa80e901, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfRange_,                         0xaa80e7ff, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfRangeACP_,                      0x057a6296, 0x029b, 0x4154, 0xb7, 0x9a, 0x0d, 0x46, 0x1d, 0x4e, 0xa9, 0x4c);
TT_GUID(IID_ITfEditRecord_,                    0x42d4d099, 0x7c1a, 0x4a89, 0xb8, 0x36, 0x6c, 0x6f, 0x22, 0x16, 0x0d, 0xf0);
TT_GUID(IID_ITfTextEditSink_,                  0x8127d409, 0xccd3, 0x4683, 0x96, 0x7a, 0xb4, 0x3d, 0x5b, 0x48, 0x2b, 0xf7);
TT_GUID(IID_ITfTextInputProcessor_,            0xaa80e7f7, 0x2021, 0x11d2, 0x93, 0xe0, 0x00, 0x60, 0xb0, 0x67, 0xb8, 0x6e);
TT_GUID(IID_ITfInputProcessorProfileActivationSink_, 0x71c6e74e, 0x0f28, 0x11d8, 0xa8, 0x2a, 0x00, 0x06, 0x5b, 0x84, 0x43, 0x5c);
TT_GUID(IID_ITfUIElementSink_,                 0xea1ea136, 0x19df, 0x11d7, 0xa6, 0xd2, 0x00, 0x06, 0x5b, 0x84, 0x43, 0x5c);
TT_GUID(IID_ITfFunctionProvider_,              0x101d6610, 0x0990, 0x11d3, 0x8d, 0xf0, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(IID_ITfFnReconversion_,                0x4cea93c0, 0x0a58, 0x11d3, 0x8d, 0xf0, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(IID_IEnumTfRanges_,                    0xf99d3f40, 0x8e32, 0x11d2, 0xbf, 0x46, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(IID_ITfReadOnlyProperty_,              0x17d49a3d, 0xf8b8, 0x4b2f, 0xb2, 0x54, 0x52, 0x31, 0x9d, 0xd6, 0x4c, 0x53);
TT_GUID(IID_ITfProperty_,                      0xe2449660, 0x9542, 0x11d2, 0xbf, 0x46, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(IID_ITfRangeBackup_,                   0x463a506d, 0x6992, 0x49d2, 0x9b, 0x88, 0x93, 0xd5, 0x5e, 0x70, 0xbb, 0x16);
TT_GUID(IID_ITfComposition_,                   0x20168d64, 0x5a8f, 0x4a5a, 0xb7, 0xbd, 0xcf, 0xa2, 0x9f, 0x4d, 0x0f, 0xd9);
TT_GUID(IID_ITfCompositionView_,               0xd7540241, 0xf9a1, 0x4364, 0xbe, 0xfc, 0xdb, 0xcd, 0x2c, 0x43, 0x95, 0xb7);
TT_GUID(IID_ITfCandidateList_,                 0xa3ad50fb, 0x9bdb, 0x49e3, 0xa8, 0x43, 0x6c, 0x76, 0x52, 0x0f, 0xbf, 0x5d);
TT_GUID(IID_ITfCandidateString_,               0x581f317e, 0xfd9d, 0x443f, 0xb9, 0x72, 0xed, 0x00, 0x46, 0x7c, 0x5d, 0x40);
TT_GUID(IID_IEnumTfCandidates_,                0xdefb1926, 0x6c80, 0x4ce8, 0x87, 0xd4, 0xd6, 0xb7, 0x2b, 0x81, 0x2b, 0xde);
TT_GUID(GUID_SYSTEM_FUNCTIONPROVIDER_,         0x9a698bb0, 0x0f21, 0x11d3, 0x8d, 0xf1, 0x00, 0x10, 0x5a, 0x27, 0x99, 0xb5);
TT_GUID(GUID_TFCAT_TIP_KEYBOARD_,              0x34745c63, 0xb2f0, 0x4784, 0x8b, 0x67, 0x5e, 0x12, 0xc8, 0x70, 0x1a, 0x31);
TT_GUID(GUID_NULL_,                            0x00000000, 0x0000, 0x0000, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);

struct GuidLess {
    bool operator()(const GUID &a, const GUID &b) const { return memcmp(&a, &b, sizeof(GUID)) < 0; }
};

static LONG g_msctf_live_objects = 0;

static void obj_inc(void) { __atomic_add_fetch(&g_msctf_live_objects, 1, __ATOMIC_RELAXED); }
static void obj_dec(void) { __atomic_sub_fetch(&g_msctf_live_objects, 1, __ATOMIC_RELAXED); }

/* ================================================================== Generic helpers */

#define MSCTF_CACHED_BUILTIN(dll, name) ({ static void *tt_cached_slot_ = nullptr; tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })

static HKL_ current_hkl(void)
{
    auto fn = (HANDLE (WINAPI *)(DWORD))MSCTF_CACHED_BUILTIN("user32", "GetKeyboardLayout");
    HANDLE h = fn ? fn(0) : nullptr;
    if (!h) {
        auto lcid_fn = (DWORD (WINAPI *)(void))MSCTF_CACHED_BUILTIN("kernel32", "GetUserDefaultLCID");
        DWORD lcid = lcid_fn ? lcid_fn() : 0x0409u;
        WORD lang = (WORD)(lcid & 0xFFFFu);
        h = (HANDLE)(uintptr_t)(((uintptr_t)lang << 16) | lang);
    }
    return h;
}

static LANGID current_langid(void)
{
    uintptr_t h = (uintptr_t)current_hkl();
    LANGID l = (LANGID)(h & 0xFFFFu);
    return l ? l : (LANGID)0x0409u;
}

static std::vector<HKL_> query_hkl_list(void)
{
    std::vector<HKL_> list;
    auto fn = (int (WINAPI *)(int, HANDLE *))MSCTF_CACHED_BUILTIN("user32", "GetKeyboardLayoutList");
    if (fn) {
        int n = fn(0, nullptr);
        if (n > 0 && n <= 256) {
            struct HklBuf { HKL_ a[256]; };
            tt::GuestScratch<HklBuf> buf;
            if (buf) {
                int got = fn(n, buf->a);
                if (got > 0 && got <= n) list.assign(buf->a, buf->a + got);
            }
        }
    }
    if (list.empty()) list.push_back(current_hkl());
    return list;
}

template <typename T>
static inline bool ctf_poke(T *dst, const T &val)
{
    return tt_poke_copy(dst, &val, sizeof(T));
}

/* Safe sink container: QI and Release and callbacks ALWAYS happen outside the lock. */
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static inline WINAPI HRESULT probe_qi_iid(const GUID *p, void **out, GUID *gid)
{
    if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
    if (!tt_probe_read_guid(p, gid)) return E_INVALIDARG;
    return S_OK;
}

template <typename T>
static inline void com_safe_addref(T *p)
{
    tt::com_addref_safe(p);
}
template <typename T>
static inline void com_safe_release(T *p)
{
    tt::com_release_safe(p);
}

template <typename T>
using ComHolder = tt::ComBoxNode<T>;

template <typename T>
using ComBox = tt::ComBox<T>;

template <typename T>
static void unref_com_holder(void *p)
{
    if (p && !tt_unwind_ending) static_cast<ComHolder<T> *>(p)->release();
}
template <typename T>
static void unref_raw_com(void *p)
{
    if (p && !tt_unwind_ending) com_safe_release(static_cast<T *>(p));
}
template <typename T>
static void drain_combox_vec_elems(std::vector<ComBox<T>> &v)
{
    while (!v.empty()) {
        ComBox<T> b = std::move(v.back());
        v.pop_back();
        b.reset();
    }
}
template <typename T>
static void drain_combox_vec(void *p)
{
    auto *v = static_cast<std::vector<ComBox<T>> *>(p);
    if (!v) return;
    if (!tt_unwind_ending) {
        tt::UnwindUndo rearm(v, drain_combox_vec<T>);
        drain_combox_vec_elems(*v);
        rearm.end();
    } else {
        for (auto &b : *v) (void)b.detach();
    }
    delete v;
}
template <typename K, typename T>
static void drain_pair_combox_vec_elems(std::vector<std::pair<K, ComBox<T>>> &v)
{
    while (!v.empty()) {
        ComBox<T> b = std::move(v.back().second);
        v.pop_back();
        b.reset();
    }
}
template <typename K, typename T>
static void drain_pair_combox_vec(void *p)
{
    auto *v = static_cast<std::vector<std::pair<K, ComBox<T>>> *>(p);
    if (!v) return;
    if (!tt_unwind_ending) {
        tt::UnwindUndo rearm(v, drain_pair_combox_vec<K, T>);
        drain_pair_combox_vec_elems(*v);
        rearm.end();
    } else {
        for (auto &e : *v) (void)e.second.detach();
    }
    delete v;
}
template <typename T> static ComBox<T> adopt_com(T *p)
{
    return ComBox<T>::adopt(p);
}
template <typename T> static ComBox<T> retain_com(T *p, size_t min_slots = 3)
{
    if (!p || !tt_probe_com_iface(p, min_slots, true)) return {};
    return ComBox<T>::retain(p);
}

template <class D>
static inline bool ctf_deque_can_push(const D &d, size_t add = 1u) noexcept
{
    using T = typename D::value_type;
    if (!add) return true;
    const size_t chunk_bytes = sizeof(T) > 512u ? sizeof(T) : 512u;
    const size_t per_chunk = sizeof(T) < 512u ? (512u / sizeof(T)) : 1u;
    const size_t new_chunks = (add - 1u) / per_chunk + 1u;
    size_t chunks = 0, map_slots = 0, chunk_total = 0, map_bytes = 0, need = 0;
    if (__builtin_add_overflow(d.size() / per_chunk, new_chunks, &chunks) ||
        __builtin_add_overflow(chunks, (size_t)9u, &map_slots) ||
        __builtin_mul_overflow(new_chunks, chunk_bytes, &chunk_total) ||
        __builtin_mul_overflow(map_slots, (size_t)(4u * sizeof(void *)), &map_bytes) ||
        __builtin_add_overflow(chunk_total, map_bytes, &need))
        return false;
    return tt::try_alloc_probe(need);
}

template <class M>
static inline bool ctf_map_can_insert(const M &) noexcept
{
    return tt::try_alloc_probe(sizeof(typename M::value_type) + 64u);
}

static inline HRESULT ctf_qi_local(IUnknown *obj, const GUID &iid, void **out)
{
    *out = nullptr;
    tt::StackGuid g(iid);
    if (!g) return E_OUTOFMEMORY;
    void *res = nullptr;
    HRESULT hr;
    {
        tt::AppCall app;
        hr = obj->QueryInterface(g, &res);
    }
    *out = res;
    return hr;
}

static HRESULT ctf_copy_guest_wstr_n(const WCHAR *src, size_t n, std::u16string &out)
{
    out.clear();
    if (n == 0) return S_OK;
    if (!src) return E_INVALIDARG;
    size_t bytes = 0;
    if (__builtin_mul_overflow(n, sizeof(WCHAR), &bytes)) return E_INVALIDARG;
    if (!tt_mem_readable(src, bytes)) return E_INVALIDARG;
    if (n > out.max_size()) return E_OUTOFMEMORY;
    if (n > out.capacity()) {
        std::u16string().swap(out);
        size_t probe = 0;
        if (__builtin_add_overflow(bytes, sizeof(WCHAR) + 64u, &probe) || !tt::try_alloc_probe(probe))
            return E_OUTOFMEMORY;
    }
    out.resize(n);
    if (!tt_peek_copy(out.data(), src, bytes)) { std::u16string().swap(out); return E_INVALIDARG; }
    return S_OK;
}

static HRESULT ctf_copy_guest_wstr_z(const WCHAR *src, std::u16string &out)
{
    tt_probe_str_status st = tt_peek_cstr_u16(src, out, SIZE_MAX, false);
    if (st == TT_PROBE_STR_OK) return S_OK;
    return st == TT_PROBE_STR_OOM ? E_OUTOFMEMORY : E_INVALIDARG;
}

struct SinkEntry {
    DWORD     cookie = 0;
    GUID      iid {};
    ComBox<IUnknown> unk;
};

class SinkTable {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD next_cookie_ = 1;
    std::vector<SinkEntry> sinks_;

public:
    ~SinkTable()
    {
        std::vector<SinkEntry> rel;
        pthread_mutex_lock(&lock_);
        rel.swap(sinks_);
        pthread_mutex_unlock(&lock_);
        if (tt_unwind_ending) {
            for (auto &e : rel) (void)e.unk.detach();
        } else {
            while (!rel.empty()) {
                ComBox<IUnknown> b = std::move(rel.back().unk);
                rel.pop_back();
                b.reset();
            }
        }
        pthread_mutex_destroy(&lock_);
    }

    bool pop_one(ComBox<IUnknown> &out)
    {
        tt::ScopedLock lk(lock_);
        if (sinks_.empty()) return false;
        out = std::move(sinks_.back().unk);
        sinks_.pop_back();
        return true;
    }

    void detach_all_no_release()
    {
        tt::ScopedLock lk(lock_);
        for (auto &e : sinks_) (void)e.unk.detach();
        sinks_.clear();
    }

    static bool read_refguid(const GUID &r, GUID *out)
    {
        const GUID *p = tt_refiid_ptr(r);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return false;
        *out = *p;
        return true;
    }

    HRESULT advise(const GUID &riid, IUnknown *punk, DWORD *pdwCookie)
    {
        if (!pdwCookie || !tt_mem_writable(pdwCookie, sizeof(DWORD))) return E_INVALIDARG;
        *pdwCookie = TF_INVALID_COOKIE_;
        if (!punk || !tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
        GUID iid;
        if (!read_refguid(riid, &iid)) return E_INVALIDARG;

        void *queried = nullptr;
        HRESULT hr = ctf_qi_local(punk, iid, &queried);
        if (hr != S_OK || !queried || !tt_probe_com_iface(queried, 3, true)) return CONNECT_E_NOCONNECTION_;

        ComBox<IUnknown> box = adopt_com((IUnknown *)queried);
        if (!box) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        if (!tt::try_vec_grow(sinks_, sinks_.size() + 1u)) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY;
        }
        DWORD c = next_cookie_++;
        if (c == TF_INVALID_COOKIE_) c = next_cookie_++;
        sinks_.push_back({ c, iid, std::move(box) });
        pthread_mutex_unlock(&lock_);

        if (!ctf_poke(pdwCookie, c)) {
            unadvise(c);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI unadvise(DWORD cookie)
    {
        if (cookie == TF_INVALID_COOKIE_) return E_INVALIDARG;
        ComBox<IUnknown> rel;
        pthread_mutex_lock(&lock_);
        for (auto it = sinks_.begin(); it != sinks_.end(); ++it) {
            if (it->cookie == cookie) {
                rel = std::move(it->unk);
                sinks_.erase(it);
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!rel) return CONNECT_E_NOCONNECTION_;
        return S_OK;
    }

    std::vector<IUnknown *> snapshot(const GUID &riid)
    {
        GUID iid;
        if (!read_refguid(riid, &iid)) return {};
        struct SnapGuard {
            std::vector<ComBox<IUnknown>> boxes;
            std::vector<IUnknown *> out;
            static void cleanup(void *p)
            {
                auto *s = static_cast<SnapGuard *>(p);
                if (!s) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(s, cleanup);
                    while (!s->out.empty()) {
                        IUnknown *u = s->out.back();
                        s->out.pop_back();
                        com_safe_release(u);
                    }
                    drain_combox_vec_elems(s->boxes);
                    rearm.end();
                } else {
                    for (auto &b : s->boxes) (void)b.detach();
                }
                delete s;
            }
        };
        auto *sg = new (std::nothrow) SnapGuard();
        if (!sg) return {};
        pthread_mutex_lock(&lock_);
        size_t match_n = 0;
        for (auto &e : sinks_) if (e.iid == iid && e.unk) match_n++;
        if (match_n && !tt::try_vec_grow(sg->boxes, match_n)) {
            pthread_mutex_unlock(&lock_);
            delete sg;
            return {};
        }
        for (auto &e : sinks_) {
            if (e.iid == iid && e.unk) sg->boxes.push_back(e.unk);
        }
        pthread_mutex_unlock(&lock_);
        if (!sg->boxes.empty() && !tt::try_vec_grow(sg->out, sg->boxes.size())) {
            delete sg;
            return {};
        }
        tt::UnwindUndo guard(sg, SnapGuard::cleanup);
        for (auto &b : sg->boxes) {
            IUnknown *p = b.get();
            if (p && tt_probe_com_iface(p, 3, true)) {
                com_safe_addref(p);
                sg->out.push_back(p);
            }
        }
        drain_combox_vec_elems(sg->boxes);
        std::vector<IUnknown *> out = std::move(sg->out);
        guard.end();
        delete sg;
        return out;
    }
};

struct SinkListUndo {
    std::vector<IUnknown *> list;
    size_t idx = 0;
    IUnknown *extra = nullptr;
    void drain()
    {
        while (idx < list.size()) {
            IUnknown *s = list[idx++];
            com_safe_release(s);
        }
        if (extra) {
            IUnknown *ex = extra;
            extra = nullptr;
            com_safe_release(ex);
        }
    }
    static void run(void *p)
    {
        auto *u = static_cast<SinkListUndo *>(p);
        if (!u) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(u, run);
            u->drain();
            rearm.end();
        }
        delete u;
    }
};

template <typename Fn>
static void notify_sinks_guarded(SinkTable &sinks, const GUID &iid, size_t slots, Fn &&fn)
{
    auto list = sinks.snapshot(iid);
    if (list.empty()) return;
    auto *su = new (std::nothrow) SinkListUndo();
    if (!su) {
        for (IUnknown *u : list) com_safe_release(u);
        return;
    }
    su->list = std::move(list);
    tt::UnwindUndo guard(su, SinkListUndo::run);
    while (su->idx < su->list.size()) {
        IUnknown *u = su->list[su->idx];
        if (tt_probe_com_iface(u, slots, true)) {
            tt::AppCall app;
            fn(u);
        }
        su->idx++;
        com_safe_release(u);
    }
    su->drain();
    guard.end();
    delete su;
}

/* Generic tear-off for ITfSource delegating lifetime & QI to Owner */
template <class Owner>
class SourceTearOff final : public ITfSource_ {
    Owner *owner_;
    SinkTable *table_;
public:
    SourceTearOff(Owner *o, SinkTable *t) : owner_(o), table_(t) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI AdviseSink(const GUID &riid, IUnknown *punk, DWORD *pdwCookie) override
    {
        tt::SelfPin<Owner> self_pin(owner_);
        return table_->advise(riid, punk, pdwCookie);
    }
    HRESULT WINAPI UnadviseSink(DWORD dwCookie) override { return table_->unadvise(dwCookie); }
};

/* ================================================================== Generic Enumerators */

class EnumGuidImpl final : public tt::Com<EnumGuidImpl, IEnumGUID_> {
    std::vector<GUID> items_;
    size_t pos_ = 0;
public:
    EnumGuidImpl(std::vector<GUID> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) { obj_inc(); }
    ~EnumGuidImpl() { obj_dec(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IEnumGUID_ });
    }
    HRESULT WINAPI Next(ULONG celt, GUID *rgelt, ULONG *pceltFetched) override
    {
        if (!rgelt || (celt > 1 && !pceltFetched)) return E_POINTER;
        if (pceltFetched && !tt_mem_writable(pceltFetched, sizeof(ULONG))) return E_POINTER;
        if (celt > 0) {
            size_t bytes = 0;
            if (__builtin_mul_overflow((size_t)celt, sizeof(GUID), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_POINTER;
        }
        ULONG fetched = 0;
        while (fetched < celt && pos_ < items_.size())
            rgelt[fetched++] = items_[pos_++];
        if (pceltFetched) *pceltFetched = fetched;
        return fetched == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumGUID_ **ppenum) override
    {
        if (!ppenum || !tt_mem_writable(ppenum, sizeof(void *))) return E_POINTER;
        EnumGuidImpl *c = new (std::nothrow) EnumGuidImpl(items_, pos_);
        if (!c) { *ppenum = nullptr; return E_OUTOFMEMORY; }
        *ppenum = c;
        return S_OK;
    }
};

template <class EnumIface, class ElemIface, const GUID *EnumIID>
class TfObjEnum final : public tt::Com<TfObjEnum<EnumIface, ElemIface, EnumIID>, EnumIface> {
    LONG own_refs_ = 1;
    std::vector<ElemIface *> items_;
    size_t pos_ = 0;
    struct AdoptTag {};
    TfObjEnum(AdoptTag, std::vector<ElemIface *> items, size_t pos) : items_(std::move(items)), pos_(pos) { obj_inc(); }
public:
    static void drain_held(void *p)
    {
        auto *v = static_cast<std::vector<ElemIface *> *>(p);
        if (!v) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(v, drain_held);
            while (!v->empty()) {
                ElemIface *x = v->back();
                v->pop_back();
                com_safe_release(x);
            }
            rearm.end();
        }
        delete v;
    }
    static TfObjEnum *create(const std::vector<ElemIface *> &items, size_t pos = 0)
    {
        auto *held = new (std::nothrow) std::vector<ElemIface *>();
        if (!held) return nullptr;
        held->reserve(items.size());
        tt::UnwindUndo guard(held, drain_held);
        for (auto *p : items) {
            com_safe_addref(p);
            held->push_back(p);
        }
        auto *e = new (std::nothrow) TfObjEnum(AdoptTag{}, {}, pos);
        if (!e) {
            while (!held->empty()) {
                ElemIface *x = held->back();
                held->pop_back();
                com_safe_release(x);
            }
            guard.end();
            delete held;
            return nullptr;
        }
        e->items_ = std::move(*held);
        guard.end();
        delete held;
        return e;
    }
    TfObjEnum(std::vector<ElemIface *> items, size_t pos = 0) : items_(std::move(items)), pos_(pos)
    {
        obj_inc();
        for (auto *p : items_) com_safe_addref(p);
    }
    ~TfObjEnum()
    {
        obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TfObjEnum *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->items_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                ElemIface *x = self->items_.back();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                com_safe_release(x);
            }
            retry.end();
        }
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
        return this->qi(iid, out, { EnumIID });
    }
    HRESULT WINAPI Clone(EnumIface **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        auto *c = create(items_, pos_);
        if (!c) return E_OUTOFMEMORY;
        EnumIface *out_e = c;
        if (!ctf_poke(ppEnum, out_e)) { c->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI Next(ULONG ulCount, ElemIface **rgOut, ULONG *pcFetched) override
    {
        if (!rgOut || (ulCount > 1 && !pcFetched)) return E_POINTER;
        if (pcFetched && !tt_mem_writable(pcFetched, sizeof(ULONG))) return E_POINTER;
        if (ulCount > 0) {
            size_t bytes = 0;
            if (__builtin_mul_overflow((size_t)ulCount, sizeof(ElemIface *), &bytes) || !tt_mem_writable(rgOut, bytes))
                return E_POINTER;
        }
        tt::SelfPin<TfObjEnum> self_pin(this);
        struct NextGuard {
            ElemIface **out;
            std::vector<ElemIface *> added;
            void drain()
            {
                ElemIface *z = nullptr;
                while (!added.empty()) {
                    size_t i = added.size() - 1;
                    ElemIface *x = added.back();
                    added.pop_back();
                    tt_poke_copy(&out[i], &z, sizeof z);
                    com_safe_release(x);
                }
            }
            static void cleanup(void *p)
            {
                auto *g = static_cast<NextGuard *>(p);
                if (!g) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(g, cleanup);
                    g->drain();
                    rearm.end();
                }
                delete g;
            }
        };
        auto *ng = new (std::nothrow) NextGuard{ rgOut, {} };
        if (!ng) return E_OUTOFMEMORY;
        size_t avail = pos_ < items_.size() ? (items_.size() - pos_) : 0;
        size_t want = (size_t)ulCount < avail ? (size_t)ulCount : avail;
        if (want > 0 && !tt::try_vec_grow(ng->added, want)) {
            delete ng;
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo guard(ng, NextGuard::cleanup);
        ULONG fetched = 0;
        size_t start_pos = pos_;
        while (fetched < ulCount && pos_ < items_.size()) {
            ElemIface *p = items_[pos_++];
            com_safe_addref(p);
            ng->added.push_back(p);
            fetched++;
        }
        bool ok = (fetched == 0 || tt_poke_copy(rgOut, ng->added.data(), (size_t)fetched * sizeof(ElemIface *))) &&
                  (!pcFetched || ctf_poke(pcFetched, fetched));
        if (!ok) {
            pos_ = start_pos;
            ng->drain();
            guard.end();
            delete ng;
            return E_POINTER;
        }
        guard.end();
        delete ng;
        return fetched == ulCount ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Skip(ULONG ulCount) override
    {
        if (ulCount > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += ulCount;
        return S_OK;
    }
};

template <class EnumIface, class ValT, const GUID *EnumIID>
class TfValEnum final : public tt::Com<TfValEnum<EnumIface, ValT, EnumIID>, EnumIface> {
    std::vector<ValT> items_;
    size_t pos_ = 0;
public:
    TfValEnum(std::vector<ValT> items, size_t pos = 0) : items_(std::move(items)), pos_(pos) { obj_inc(); }
    ~TfValEnum() { obj_dec(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return this->qi(iid, out, { EnumIID });
    }
    HRESULT WINAPI Clone(EnumIface **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        auto *c = new (std::nothrow) TfValEnum(items_, pos_);
        if (!c) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = c;
        return S_OK;
    }
    HRESULT WINAPI Next(ULONG ulCount, ValT *rgOut, ULONG *pcFetched) override
    {
        if (!rgOut || (ulCount > 1 && !pcFetched)) return E_POINTER;
        if (pcFetched && !tt_mem_writable(pcFetched, sizeof(ULONG))) return E_POINTER;
        if (ulCount > 0) {
            size_t bytes = 0;
            if (__builtin_mul_overflow((size_t)ulCount, sizeof(ValT), &bytes) || !tt_mem_writable(rgOut, bytes))
                return E_POINTER;
        }
        ULONG fetched = 0;
        while (fetched < ulCount && pos_ < items_.size())
            rgOut[fetched++] = items_[pos_++];
        if (pcFetched) *pcFetched = fetched;
        return fetched == ulCount ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Skip(ULONG ulCount) override
    {
        if (ulCount > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
        pos_ += ulCount;
        return S_OK;
    }
};

/* ================================================================== Compartments */

class CompartmentImpl final : public tt::Com<CompartmentImpl, ITfCompartment_> {
    LONG own_refs_ = 1;
    GUID guid_;
    bool global_owned_ = false;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    VARIANT val_ {};          /* holds VT_EMPTY, VT_I4, or VT_BSTR (never raw VT_UNKNOWN) */
    bool has_unk_ = false;    /* true when compartment holds VT_UNKNOWN (punkVal may be null) */
    ComBox<IUnknown> val_unk_;
    TfClientId owner_ = 0;
    SinkTable sinks_;
    SourceTearOff<CompartmentImpl> source_tearoff_;

public:
    explicit CompartmentImpl(const GUID &g, bool global_owned = false)
        : guid_(g), global_owned_(global_owned), source_tearoff_(this, &sinks_)
    {
        if (!global_owned_) obj_inc();
        tt_VariantInit(&val_);
    }
    ~CompartmentImpl()
    {
        (void)val_unk_.detach();
        sinks_.detach_all_no_release();
        pthread_mutex_destroy(&lock_);
        if (!global_owned_) obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CompartmentImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (self->val_.vt != VT_EMPTY) {
                VARIANT v = self->val_;
                tt_VariantInit(&self->val_);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt_VariantClear(&v);
            }
            if (auto *u = self->val_unk_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                u->release();
            }
            ComBox<IUnknown> s;
            while (self->sinks_.pop_one(s)) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                s.reset();
            }
            retry.end();
        } else {
            tt_VariantInit(&self->val_);
            (void)self->val_unk_.detach();
            self->sinks_.detach_all_no_release();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    void notify_changed()
    {
        auto list = sinks_.snapshot(IID_ITfCompartmentEventSink_);
        if (list.empty()) return;
        auto *su = new (std::nothrow) SinkListUndo();
        if (!su) {
            for (IUnknown *u : list) com_safe_release(u);
            return;
        }
        su->list = std::move(list);
        tt::UnwindUndo guard(su, SinkListUndo::run);
        while (su->idx < su->list.size()) {
            IUnknown *u = su->list[su->idx];
            if (tt_probe_com_iface(u, 4, true)) {
                tt::AppCall app;
                ((ITfCompartmentEventSink_ *)u)->OnChange(guid_);
            }
            su->idx++;
            com_safe_release(u);
        }
        su->drain();
        guard.end();
        delete su;
    }

    void clear_value()
    {
        VARIANT old {};
        ComBox<IUnknown> old_unk;
        pthread_mutex_lock(&lock_);
        old = val_;
        tt_VariantInit(&val_);
        has_unk_ = false;
        old_unk = std::move(val_unk_);
        owner_ = 0;
        pthread_mutex_unlock(&lock_);
        tt_VariantClear(&old);
        old_unk.reset();
        notify_changed();
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_ITfCompartment_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITfCompartment_ *>(this), static_cast<ITfCompartment_ *>(this));
        }
        if (g == IID_ITfSource_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITfSource_ *>(&source_tearoff_), static_cast<ITfCompartment_ *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI SetValue(TfClientId tid, const VARIANT *pvarValue) override
    {
        if (!pvarValue || !tt_mem_readable(pvarValue, sizeof(VARIANT))) return E_INVALIDARG;
        VARIANT in = *pvarValue;
        if (in.vt != VT_I4 && in.vt != VT_BSTR &&
            in.vt != VT_UNKNOWN && in.vt != VT_EMPTY)
            return E_INVALIDARG;

        tt::SelfPin<CompartmentImpl> self_pin(this);
        VARIANT copy {};
        tt_VariantInit(&copy);
        bool new_has_unk = false;
        ComBox<IUnknown> new_unk;
        if (in.vt == VT_UNKNOWN) {
            new_has_unk = true;
            if (in.punkVal) {
                if (!tt_probe_com_iface(in.punkVal, 3, true)) return E_INVALIDARG;
                new_unk = retain_com(in.punkVal, 3);
                if (!new_unk) return E_OUTOFMEMORY;
            }
        } else if (in.vt != VT_EMPTY) {
            HRESULT hr = tt_VariantCopy(&copy, &in);
            if (hr != S_OK) return hr;
        }

        VARIANT old {};
        ComBox<IUnknown> old_unk;
        pthread_mutex_lock(&lock_);
        if (!owner_) owner_ = tid;
        old = val_;
        val_ = copy;
        has_unk_ = new_has_unk;
        old_unk = std::move(val_unk_);
        val_unk_ = std::move(new_unk);
        pthread_mutex_unlock(&lock_);

        tt_VariantClear(&old);
        old_unk.reset();
        notify_changed();
        return S_OK;
    }

    HRESULT WINAPI GetValue(VARIANT *pvarValue) override
    {
        if (!pvarValue || !tt_mem_writable(pvarValue, sizeof(VARIANT))) return E_INVALIDARG;
        tt_VariantInit(pvarValue);
        VARIANT snap {};
        tt_VariantInit(&snap);
        pthread_mutex_lock(&lock_);
        if (has_unk_) {
            ComBox<IUnknown> unk = val_unk_;
            pthread_mutex_unlock(&lock_);
            IUnknown *p = unk ? unk.get() : nullptr;
            if (p) {
                if (!tt_probe_com_iface(p, 3, true)) return E_FAIL;
                auto *h = unk.detach();
                tt::UnwindUndo unk_guard(h, unref_com_holder<IUnknown>);
                {
                    tt::AppCall app;
                    p->AddRef();
                }
                unk_guard.end();
                unref_com_holder<IUnknown>(h);
            }
            VARIANT outv {};
            tt_VariantInit(&outv);
            outv.vt = VT_UNKNOWN;
            outv.punkVal = p;
            if (!ctf_poke(pvarValue, outv)) {
                com_safe_release(p);
                return E_POINTER;
            }
            return S_OK;
        }
        if (val_.vt == VT_EMPTY) {
            pthread_mutex_unlock(&lock_);
            return S_FALSE;
        }
        HRESULT hr = tt_VariantCopy(&snap, &val_);
        pthread_mutex_unlock(&lock_);
        if (hr != S_OK) return hr;
        if (!ctf_poke(pvarValue, snap)) {
            tt_VariantClear(&snap);
            return E_POINTER;
        }
        return S_OK;
    }
};

class CompartmentMgrImpl final : public tt::Com<CompartmentMgrImpl, ITfCompartmentMgr_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::map<GUID, ComBox<CompartmentImpl>, GuidLess> comps_;
    bool global_singleton_ = false;

public:
    explicit CompartmentMgrImpl(bool is_global = false) : global_singleton_(is_global)
    {
        if (!global_singleton_) obj_inc();
    }
    ~CompartmentMgrImpl()
    {
        for (auto &kv : comps_) (void)kv.second.detach();
        pthread_mutex_destroy(&lock_);
        if (!global_singleton_) obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CompartmentMgrImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->comps_.empty()) {
                auto it = self->comps_.begin();
                auto *node = it->second.detach();
                self->comps_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (node) node->release();
            }
            retry.end();
        } else {
            for (auto &kv : self->comps_) (void)kv.second.detach();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfCompartmentMgr_ });
    }

    HRESULT WINAPI GetCompartment(const GUID &rguid, ITfCompartment_ **ppcomp) override
    {
        if (!ppcomp || !tt_mem_writable(ppcomp, sizeof(void *))) return E_POINTER;
        *ppcomp = nullptr;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        ComBox<CompartmentImpl> box;
        pthread_mutex_lock(&lock_);
        auto it = comps_.find(g);
        if (it != comps_.end()) box = it->second;
        pthread_mutex_unlock(&lock_);
        if (!box) {
            auto *fresh = new (std::nothrow) CompartmentImpl(g, global_singleton_);
            if (!fresh) return E_OUTOFMEMORY;
            ComBox<CompartmentImpl> cand = adopt_com(fresh);
            if (!cand) return E_OUTOFMEMORY;
            pthread_mutex_lock(&lock_);
            if (comps_.find(g) == comps_.end() && !ctf_map_can_insert(comps_)) {
                pthread_mutex_unlock(&lock_);
                return E_OUTOFMEMORY;
            }
            auto res = comps_.emplace(g, cand);
            box = res.first->second;
            pthread_mutex_unlock(&lock_);
        }
        CompartmentImpl *comp = box.get();
        if (!comp) return E_OUTOFMEMORY;
        comp->AddRef();
        *ppcomp = comp;
        return S_OK;
    }

    HRESULT WINAPI ClearCompartment(TfClientId tid, const GUID &rguid) override
    {
        (void)tid;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        ComBox<CompartmentImpl> box;
        pthread_mutex_lock(&lock_);
        auto it = comps_.find(g);
        if (it != comps_.end()) {
            box = std::move(it->second);
            comps_.erase(it);
        }
        pthread_mutex_unlock(&lock_);
        if (!box) return S_OK;
        box->clear_value();
        return S_OK;
    }

    HRESULT WINAPI EnumCompartments(IEnumGUID_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_POINTER;
        *ppEnum = nullptr;
        std::vector<GUID> guids;
        pthread_mutex_lock(&lock_);
        if (!comps_.empty() && !tt::try_vec_grow(guids, comps_.size())) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY;
        }
        for (auto &kv : comps_) guids.push_back(kv.first);
        pthread_mutex_unlock(&lock_);
        EnumGuidImpl *e = new (std::nothrow) EnumGuidImpl(std::move(guids));
        if (!e) return E_OUTOFMEMORY;
        *ppEnum = e;
        return S_OK;
    }
};

template <class Owner>
class CompartmentMgrTearOff final : public ITfCompartmentMgr_ {
    Owner *owner_;
    CompartmentMgrImpl *mgr_;
public:
    CompartmentMgrTearOff(Owner *o, CompartmentMgrImpl *m) : owner_(o), mgr_(m) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner_->AddRef(); }
    ULONG WINAPI Release() override { return owner_->Release(); }
    HRESULT WINAPI GetCompartment(const GUID &rguid, ITfCompartment_ **ppcomp) override { return mgr_->GetCompartment(rguid, ppcomp); }
    HRESULT WINAPI ClearCompartment(TfClientId tid, const GUID &rguid) override { return mgr_->ClearCompartment(tid, rguid); }
    HRESULT WINAPI EnumCompartments(IEnumGUID_ **ppEnum) override { return mgr_->EnumCompartments(ppEnum); }
};

static CompartmentMgrImpl *g_global_comp_mgr = nullptr;

static CompartmentMgrImpl *get_global_comp_mgr(void)
{
    CompartmentMgrImpl *m = __atomic_load_n(&g_global_comp_mgr, __ATOMIC_ACQUIRE);
    if (!m) {
        auto *cand = new (std::nothrow) CompartmentMgrImpl(true);
        if (!cand) return nullptr;
        CompartmentMgrImpl *expected = nullptr;
        if (__atomic_compare_exchange_n(&g_global_comp_mgr, &expected, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            m = cand;
        } else {
            cand->Release();
            m = expected;
        }
    }
    if (m) m->AddRef();
    return m;
}

/* ================================================================== Context, DocumentMgr, ThreadMgr */

class ThreadMgrImpl;
class DocumentMgrImpl;
class ContextImpl;
static pthread_mutex_t g_dm_ctx_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ctx_sub_lock = PTHREAD_MUTEX_INITIALIZER;

/* Shared TfGuidAtom / TfClientId registry (CategoryMgr + ITfClientId + ThreadMgr::Activate). */
static pthread_mutex_t g_cat_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<GUID, TfGuidAtom, GuidLess> g_guid_to_atom;
static std::unordered_map<TfGuidAtom, GUID> g_atom_to_guid;
static TfGuidAtom g_next_guid_atom = 1;

static TfGuidAtom tf_register_guid_atom(const GUID &g)
{
    pthread_mutex_lock(&g_cat_lock);
    auto it = g_guid_to_atom.find(g);
    TfGuidAtom a;
    if (it != g_guid_to_atom.end()) {
        a = it->second;
    } else {
        if (!tt::try_hash_insert_probe(g_atom_to_guid, sizeof(decltype(g_guid_to_atom)::value_type) + 64u)) {
            pthread_mutex_unlock(&g_cat_lock);
            return 0; /* TF_INVALID_GUIDATOM */
        }
        a = g_next_guid_atom++;
        g_guid_to_atom[g] = a;
        g_atom_to_guid[a] = g;
    }
    pthread_mutex_unlock(&g_cat_lock);
    return a;
}

/* Range implementing ITfRange + ITfRangeACP. */
class RangeImpl final : public tt::Com<RangeImpl, ITfRangeACP_> {
    LONG own_refs_ = 1;
    ContextImpl *ctx_;
    LONG start_;
    LONG end_;
    int gstart_ = 0;
    int gend_ = 1;
public:
    RangeImpl(ContextImpl *ctx, LONG start, LONG end);
    ~RangeImpl();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    LONG acp_start() const { return start_; }
    LONG acp_end() const { return end_; }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_ITfRange_ || g == IID_ITfRangeACP_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITfRangeACP_ *>(this), static_cast<ITfRangeACP_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetText(TfEditCookie ec, DWORD dwFlags, WCHAR *pchText, ULONG cchMax, ULONG *pcch) override;
    HRESULT WINAPI SetText(TfEditCookie ec, DWORD dwFlags, const WCHAR *pchText, LONG cch) override;
    HRESULT WINAPI GetFormattedText(TfEditCookie ec, void **pp) override;
    HRESULT WINAPI GetEmbedded(TfEditCookie ec, const GUID &rguidService, const GUID &riid, IUnknown **pp) override;
    HRESULT WINAPI InsertEmbedded(TfEditCookie ec, DWORD dwFlags, void *pDataObject) override;
    HRESULT WINAPI ShiftStart(TfEditCookie ec, LONG cchReq, LONG *pcch, const void *pHalt) override;
    HRESULT WINAPI ShiftEnd(TfEditCookie ec, LONG cchReq, LONG *pcch, const void *pHalt) override;
    HRESULT WINAPI ShiftStartToRange(TfEditCookie ec, ITfRange_ *pRange, int aPos) override;
    HRESULT WINAPI ShiftEndToRange(TfEditCookie ec, ITfRange_ *pRange, int aPos) override;
    HRESULT WINAPI ShiftStartRegion(TfEditCookie, int, BOOL *pf) override
    {
        if (pf && tt_mem_writable(pf, sizeof(BOOL))) *pf = TRUE;
        return S_OK;
    }
    HRESULT WINAPI ShiftEndRegion(TfEditCookie, int, BOOL *pf) override
    {
        if (pf && tt_mem_writable(pf, sizeof(BOOL))) *pf = TRUE;
        return S_OK;
    }
    HRESULT WINAPI IsEmpty(TfEditCookie, BOOL *pfEmpty) override
    {
        if (!pfEmpty || !tt_mem_writable(pfEmpty, sizeof(BOOL))) return E_INVALIDARG;
        *pfEmpty = (start_ == end_) ? TRUE : FALSE;
        return S_OK;
    }
    HRESULT WINAPI Collapse(TfEditCookie, int aPos) override
    {
        if (aPos == 0) end_ = start_;
        else start_ = end_;
        return S_OK;
    }
    HRESULT WINAPI IsEqualStart(TfEditCookie ec, ITfRange_ *pWith, int aPos, BOOL *pf) override;
    HRESULT WINAPI IsEqualEnd(TfEditCookie ec, ITfRange_ *pWith, int aPos, BOOL *pf) override;
    HRESULT WINAPI CompareStart(TfEditCookie ec, ITfRange_ *pWith, int aPos, LONG *pl) override;
    HRESULT WINAPI CompareEnd(TfEditCookie ec, ITfRange_ *pWith, int aPos, LONG *pl) override;
    HRESULT WINAPI AdjustForInsert(TfEditCookie, ULONG, BOOL *pf) override
    {
        if (!pf || !tt_mem_writable(pf, sizeof(BOOL))) return E_INVALIDARG;
        *pf = TRUE;
        return S_OK;
    }
    HRESULT WINAPI GetGravity(int *pgStart, int *pgEnd) override
    {
        if (pgStart && tt_mem_writable(pgStart, sizeof(int))) *pgStart = gstart_;
        if (pgEnd && tt_mem_writable(pgEnd, sizeof(int))) *pgEnd = gend_;
        return S_OK;
    }
    HRESULT WINAPI SetGravity(TfEditCookie, int gStart, int gEnd) override
    {
        gstart_ = gStart;
        gend_ = gEnd;
        return S_OK;
    }
    HRESULT WINAPI Clone(ITfRange_ **ppClone) override
    {
        if (!ppClone || !tt_mem_writable(ppClone, sizeof(void *))) return E_INVALIDARG;
        auto *r = new (std::nothrow) RangeImpl(ctx_, start_, end_);
        if (!r) { *ppClone = nullptr; return E_OUTOFMEMORY; }
        *ppClone = r;
        return S_OK;
    }
    HRESULT WINAPI GetContext(ITfContext_ **ppContext) override;
    HRESULT WINAPI GetExtent(LONG *pacpAnchor, LONG *pcch) override
    {
        if (!pacpAnchor || !tt_mem_writable(pacpAnchor, sizeof(LONG)) ||
            !pcch || !tt_mem_writable(pcch, sizeof(LONG)))
            return E_INVALIDARG;
        *pacpAnchor = start_;
        *pcch = end_ >= start_ ? (end_ - start_) : 0;
        return S_OK;
    }
    HRESULT WINAPI SetExtent(LONG acpAnchor, LONG cch) override
    {
        if (acpAnchor < 0 || cch < 0) return E_INVALIDARG;
        LONG new_end = 0;
        if (__builtin_add_overflow(acpAnchor, cch, &new_end)) return E_INVALIDARG;
        start_ = acpAnchor;
        end_ = new_end;
        return S_OK;
    }
};

class EditRecordImpl final : public tt::Com<EditRecordImpl, ITfEditRecord_> {
    BOOL sel_changed_;
public:
    explicit EditRecordImpl(BOOL sel_changed = FALSE) : sel_changed_(sel_changed) { obj_inc(); }
    ~EditRecordImpl() { obj_dec(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfEditRecord_ });
    }
    HRESULT WINAPI GetSelectionStatus(BOOL *pfChanged) override
    {
        if (!pfChanged || !tt_mem_writable(pfChanged, sizeof(BOOL))) return E_INVALIDARG;
        *pfChanged = sel_changed_;
        return S_OK;
    }
    HRESULT WINAPI GetTextAndPropertyUpdates(DWORD dwFlags, const GUID **prgProperties, ULONG cProperties, IEnumTfRanges_ **ppEnum) override
    {
        (void)dwFlags;
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        *ppEnum = nullptr;
        if (cProperties > 0 && (!prgProperties || !tt_probe_read_array(prgProperties, cProperties, sizeof(const GUID *))))
            return E_INVALIDARG;
        auto *e = new (std::nothrow) TfObjEnum<IEnumTfRanges_, ITfRange_, &IID_IEnumTfRanges_>({});
        if (!e) return E_OUTOFMEMORY;
        *ppEnum = e;
        return S_OK;
    }
};

/* Standalone ITextStoreACPSink + ITextStoreACPServices (weak back-ptr to ContextImpl -> zero COM ref cycles). */
class AcpSinkImpl final : public tt::Com<AcpSinkImpl, ITextStoreACPSink_> {
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ContextImpl *ctx_; /* cleared by ContextImpl before release */

    class ServicesTearOff final : public ITextStoreACPServices_ {
        AcpSinkImpl *o_;
    public:
        explicit ServicesTearOff(AcpSinkImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI Serialize(ITfProperty_ *pProp, ITfRange_ *pRange, TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream) override;
        HRESULT WINAPI Unserialize(ITfProperty_ *pProp, const TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream, ITfPersistentPropertyLoaderACP_ *pLoader) override;
        HRESULT WINAPI ForceLoadProperty(ITfProperty_ *) override { return S_OK; }
        HRESULT WINAPI CreateRange(LONG acpStart, LONG acpEnd, ITfRangeACP_ **ppRange) override;
    } services_tearoff_;

public:
    explicit AcpSinkImpl(ContextImpl *ctx = nullptr) : ctx_(ctx), services_tearoff_(this) { obj_inc(); }
    ~AcpSinkImpl() { pthread_mutex_destroy(&lock_); obj_dec(); }

    void detach_ctx()
    {
        pthread_mutex_lock(&lock_);
        ctx_ = nullptr;
        pthread_mutex_unlock(&lock_);
    }

    ContextImpl *lock_ctx();

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_ITextStoreACPSink_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITextStoreACPSink_ *>(this), static_cast<ITextStoreACPSink_ *>(this));
        }
        if (g == IID_ITextStoreACPServices_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITextStoreACPServices_ *>(&services_tearoff_), static_cast<ITextStoreACPSink_ *>(this));
        }
        return E_NOINTERFACE;
    }

    HRESULT WINAPI OnTextChange(DWORD, const TS_TEXTCHANGE_ *) override { return S_OK; }
    HRESULT WINAPI OnSelectionChange() override;
    HRESULT WINAPI OnLayoutChange(DWORD, DWORD) override;
    HRESULT WINAPI OnStatusChange(DWORD dwFlags) override;
    HRESULT WINAPI OnAttrsChange(LONG, LONG, ULONG, const GUID *) override { return S_OK; }
    HRESULT WINAPI OnLockGranted(DWORD dwLockFlags) override;
    HRESULT WINAPI OnStartEditTransaction() override { return S_OK; }
    HRESULT WINAPI OnEndEditTransaction() override { return S_OK; }
};

class CompositionImpl;
class PropertyImpl;
static void release_composition(CompositionImpl *c);

class ContextImpl final : public ITfContext_ {
    LONG refs_ = 1;
    TfClientId owner_tid_;
    DocumentMgrImpl *dm_ = nullptr; /* guarded by g_dm_ctx_lock */
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    bool in_write_session_ = false;
    TfClientId write_tid_ = 0;
    TfEditCookie active_cookie_ = 0;
    TfEditCookie next_cookie_ = 1;
    struct PendingSessionEntry {
        uint64_t seq = 0;
        TfClientId tid = 0;
        DWORD lock_flags = 0;
        ComBox<ITfEditSession_> pes;
    };
    struct WaylandImeState {
        bool active = false;
        LONG comp_start = 0;
        LONG comp_end = 0;
        CompositionImpl *comp = nullptr; /* addref'd active Wayland composition */
    };
    std::deque<PendingSessionEntry> pending_sessions_; /* guarded by lock_ */
    uint64_t pending_seq_ = 0;                         /* monotonic id for pending_sessions_, guarded by lock_ */
    ComBox<ITextStoreACP_> text_store_;                /* guarded by lock_; retained off-lock via ComBox */
    ComBox<ITfContextOwnerCompositionSink_> owner_comp_sink_; /* guarded by lock_; QI'd on advise, dropped on unadvise */
    bool store_advised_ = false;                       /* guarded by lock_ */
    AcpSinkImpl *acp_sink_ = nullptr;                  /* guarded by lock_; detached before release */
    WaylandImeState wl_ime_;                           /* guarded by lock_ */
    bool ime_sess_pending_ = false;                    /* guarded by lock_ */
    uint64_t ime_sess_gen_ = 0;                        /* monotonic session generation, guarded by lock_ */
    bool ime_clear_pending_ = false;                   /* guarded by lock_; deferred queue clear from at_end=true */
    struct ImePendToken {
        ContextImpl *ctx;
        uint64_t gen;
        ImePendToken *next_retired = nullptr;
    };
    static inline ImePendToken *g_retired_ime_pend_ = nullptr;
    static void retire_ime_pend_token(ImePendToken *tok);
    static void repush_retired_ime_pend(void *p);
    void flush_ime_clear_locked()
    {
        if (ime_clear_pending_) {
            ime_queue_.clear();
            ime_clear_pending_ = false;
        }
    }
    static void reset_ime_pending_at_end(void *p)
    {
        if (!p) return;
        auto *t = static_cast<ImePendToken *>(p);
        if (t->ctx) {
            tt::PlainLock l(t->ctx->lock_);
            if (t->ctx->ime_sess_pending_ && t->ctx->ime_sess_gen_ == t->gen) {
                t->ctx->ime_sess_pending_ = false;
                t->ctx->ime_clear_pending_ = true;
            }
        }
        retire_ime_pend_token(t);
    }
    bool in_cursor_query_ = false;                     /* guarded by lock_; prevents recursive RequestLock */
    bool has_cached_cursor_rc_ = false;                /* guarded by lock_ */
    RECT_ cached_cursor_rc_{};                         /* guarded by lock_; screen coordinates */
    std::vector<CompositionImpl *> compositions_;            /* weak non-owning registry guarded by lock_ */
    std::vector<ComBox<ITfCompositionSink_>> drop_sinks_;    /* collected during destroy() before off-lock release */
    std::map<GUID, PropertyImpl *, GuidLess> props_;         /* weak non-owning registry guarded by lock_ */
    std::map<GUID, PropertyImpl *, GuidLess> app_props_;     /* weak non-owning registry guarded by lock_ */
    SinkTable sinks_;
    CompartmentMgrImpl *comp_mgr_ = nullptr;
    SourceTearOff<ContextImpl> source_tearoff_;
    CompartmentMgrTearOff<ContextImpl> comp_tearoff_;

    class ContextCompositionTearOff final : public ITfContextOwnerCompositionServices_ {
        ContextImpl *o_;
    public:
        explicit ContextCompositionTearOff(ContextImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }

        HRESULT WINAPI StartComposition(TfEditCookie ecWrite, ITfRange_ *pCompositionRange,
                                        ITfCompositionSink_ *pSink, ITfComposition_ **ppComposition) override;
        HRESULT WINAPI EnumCompositions(IEnumITfCompositionView_ **ppEnum) override;
        HRESULT WINAPI FindComposition(TfEditCookie ecRead, ITfRange_ *pTestRange,
                                       IEnumITfCompositionView_ **ppEnum) override;
        HRESULT WINAPI TakeOwnership(TfEditCookie ecWrite, ITfCompositionView_ *pComposition,
                                     ITfCompositionSink_ *pSink, ITfComposition_ **ppComposition) override;
        HRESULT WINAPI TerminateComposition(ITfCompositionView_ *pComposition) override;
    } comp_svc_tearoff_;

    class ContextOwnerServicesTearOff final : public ITfContextOwnerServices_ {
        ContextImpl *o_;
    public:
        explicit ContextOwnerServicesTearOff(ContextImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }

        HRESULT WINAPI OnLayoutChange() override { return S_OK; }
        HRESULT WINAPI OnStatusChange(DWORD) override { return S_OK; }
        HRESULT WINAPI OnAttributeChange(const GUID &) override { return S_OK; }
        HRESULT WINAPI Serialize(ITfProperty_ *pProp, ITfRange_ *pRange, TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream) override;
        HRESULT WINAPI Unserialize(ITfProperty_ *pProp, const TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream, ITfPersistentPropertyLoaderACP_ *pLoader) override;
        HRESULT WINAPI ForceLoadProperty(ITfProperty_ *) override { return S_OK; }
        HRESULT WINAPI CreateRange(LONG acpStart, LONG acpEnd, ITfRangeACP_ **ppRange) override
        {
            if (!ppRange || !tt_mem_writable(ppRange, sizeof(void *))) return E_INVALIDARG;
            *ppRange = nullptr;
            if (acpStart < 0 || acpEnd < acpStart) return E_INVALIDARG;
            auto *r = new (std::nothrow) RangeImpl(o_, acpStart, acpEnd);
            if (!r) return E_OUTOFMEMORY;
            *ppRange = r;
            return S_OK;
        }
    } owner_svc_tearoff_;

    class InsertAtSelectionTearOff final : public ITfInsertAtSelection_ {
        ContextImpl *o_;
    public:
        explicit InsertAtSelectionTearOff(ContextImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }

        HRESULT WINAPI InsertTextAtSelection(TfEditCookie ec, DWORD dwFlags, const WCHAR *pchText, LONG cch, ITfRange_ **ppRange) override
        {
            if (ppRange) {
                if (!tt_mem_writable(ppRange, sizeof(void *))) return E_INVALIDARG;
                *ppRange = nullptr;
            } else if (!(dwFlags & 1u /* TF_IAS_NOQUERY */)) {
                return E_INVALIDARG;
            }
            if (!o_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
            tt::SelfPin<ContextImpl> self_pin(o_);
            ULONG ucch = 0;
            if (cch == -1) {
                if (!pchText) return E_INVALIDARG;
                size_t slen = 0;
                if (!tt_peek_len(pchText, &slen) || slen > (size_t)UINT32_MAX) return E_INVALIDARG;
                ucch = (ULONG)slen;
            } else if (cch < 0) {
                return E_INVALIDARG;
            } else {
                if (cch > 0 && (!pchText || !tt_probe_read_array(pchText, (size_t)cch, sizeof(WCHAR))))
                    return E_INVALIDARG;
                ucch = (ULONG)cch;
            }
            ComBox<ITextStoreACP_> acp = o_->retain_text_store();
            LONG acp_start = 0, acp_end = 0;
            HRESULT hr = S_OK;
            if (acp) {
                struct InsStage { LONG acp_start; LONG acp_end; TS_TEXTCHANGE_ tc; };
                auto *st = static_cast<InsStage *>(tt_heap_alloc(sizeof(InsStage), true));
                if (!st) return E_OUTOFMEMORY;
                tt::UnwindUndo st_guard(st, tt_heap_free);
                auto *ah = acp.detach();
                {
                    tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
                    if (tt_probe_com_iface(ah->ptr, 17, true)) {
                        tt::AppCall app;
                        hr = ah->ptr->InsertTextAtSelection(dwFlags, pchText, ucch, &st->acp_start, &st->acp_end, &st->tc);
                    }
                    acp_guard.end();
                }
                unref_com_holder<ITextStoreACP_>(ah);
                acp_start = st->acp_start;
                acp_end = st->acp_end;
                st_guard.end();
                tt_heap_free(st);
            }
            if (hr < 0) return hr;
            if (ppRange) {
                auto *r = new (std::nothrow) RangeImpl(o_, acp_start, acp_end);
                if (!r) return E_OUTOFMEMORY;
                ITfRange_ *out_r = r;
                if (!ctf_poke(ppRange, out_r)) { r->Release(); return E_POINTER; }
            }
            return S_OK;
        }
        HRESULT WINAPI InsertEmbeddedAtSelection(TfEditCookie ec, DWORD dwFlags, void *pDataObject, ITfRange_ **ppRange) override
        {
            if (ppRange) {
                if (!tt_mem_writable(ppRange, sizeof(void *))) return E_INVALIDARG;
                *ppRange = nullptr;
            } else if (!(dwFlags & 1u /* TF_IAS_NOQUERY */)) {
                return E_INVALIDARG;
            }
            if (!pDataObject || !tt_probe_com_iface(pDataObject, 3, true)) return E_INVALIDARG;
            if (!o_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
            tt::SelfPin<ContextImpl> self_pin(o_);
            ComBox<ITextStoreACP_> acp = o_->retain_text_store();
            if (!acp || !tt_probe_com_iface(acp.get(), 18, true)) return E_FAIL;
            auto *ah = acp.detach();
            struct InsEmbStage { LONG acp_start; LONG acp_end; TS_TEXTCHANGE_ tc; };
            auto *st = static_cast<InsEmbStage *>(tt_heap_alloc(sizeof(InsEmbStage), true));
            if (!st) { unref_com_holder<ITextStoreACP_>(ah); return E_OUTOFMEMORY; }
            tt::UnwindUndo st_guard(st, tt_heap_free);
            HRESULT hr = E_FAIL;
            {
                tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
                {
                    tt::AppCall app;
                    hr = ah->ptr->InsertEmbeddedAtSelection(dwFlags, pDataObject, &st->acp_start, &st->acp_end, &st->tc);
                }
                acp_guard.end();
            }
            unref_com_holder<ITextStoreACP_>(ah);
            LONG acp_start = st->acp_start, acp_end = st->acp_end;
            st_guard.end();
            tt_heap_free(st);
            if (hr < 0) return hr;
            if (ppRange) {
                auto *r = new (std::nothrow) RangeImpl(o_, acp_start, acp_end);
                if (!r) return E_OUTOFMEMORY;
                ITfRange_ *out_r = r;
                if (!ctf_poke(ppRange, out_r)) { r->Release(); return E_POINTER; }
            }
            return S_OK;
        }
    } insert_tearoff_;

public:
    struct PendingImeEdit {
        std::u16string preedit;
        std::u16string commit;
        int cbegin = -1;
        int cend = -1;
        unsigned del_before = 0;
        unsigned del_after = 0;
        bool cancel_only = false;
    };
private:
    std::deque<PendingImeEdit> ime_queue_;             /* guarded by lock_ */
public:
    ContextImpl(TfClientId tidOwner, DocumentMgrImpl *dm,
                ComBox<ITextStoreACP_> text_store = {}, AcpSinkImpl *acp_sink = nullptr);
    ~ContextImpl();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    void clear_dm_locked() { dm_ = nullptr; }
    void clear_dm();

    bool is_valid_cookie(TfEditCookie ec)
    {
        if (!ec) return false;
        pthread_mutex_lock(&lock_);
        bool ok = (active_cookie_ != 0 && ec == active_cookie_);
        pthread_mutex_unlock(&lock_);
        return ok;
    }

    bool has_advised_text_store()
    {
        pthread_mutex_lock(&lock_);
        bool ok = (text_store_ != nullptr && store_advised_);
        pthread_mutex_unlock(&lock_);
        return ok;
    }

    ComBox<ITextStoreACP_> retain_text_store()
    {
        ComBox<ITextStoreACP_> acp;
        pthread_mutex_lock(&lock_);
        acp = text_store_;
        pthread_mutex_unlock(&lock_);
        return acp;
    }

    ComBox<ITfContextOwnerCompositionSink_> retain_owner_comp_sink()
    {
        ComBox<ITfContextOwnerCompositionSink_> s;
        pthread_mutex_lock(&lock_);
        s = owner_comp_sink_;
        pthread_mutex_unlock(&lock_);
        return s;
    }

    bool notify_owner_start_comp(CompositionImpl *comp, BOOL *pfOk);
    void notify_owner_update_comp(CompositionImpl *comp, LONG s, LONG e);
    void notify_owner_end_comp(CompositionImpl *comp);
    static void drain_retired_ime_pend();
    HRESULT run_wayland_ime_edits(TfEditCookie ec, uint64_t sess_gen);
    bool enqueue_wayland_ime_edit(PendingImeEdit ev);
    void cancel_wayland_composition();
    bool query_cursor_rect(RECT *screen_rc, bool allow_edit_session = true);
    void on_selection_or_layout_change();

    HRESULT advise_text_store()
    {
        pthread_mutex_lock(&lock_);
        bool need = (text_store_ != nullptr && !store_advised_);
        pthread_mutex_unlock(&lock_);
        if (!need) return S_OK;

        AcpSinkImpl *cand = new (std::nothrow) AcpSinkImpl(this);
        if (!cand) return E_OUTOFMEMORY;
        cand->AddRef(); /* extra ref for local use during AdviseSink outside lock */

        ComBox<ITextStoreACP_> acp;
        bool installed = false;
        pthread_mutex_lock(&lock_);
        if (text_store_ && !store_advised_) {
            acp = text_store_;
            acp_sink_ = cand;
            store_advised_ = true;
            installed = true;
        }
        pthread_mutex_unlock(&lock_);
        if (!installed) {
            cand->detach_ctx();
            cand->Release();
            cand->Release();
            return S_OK;
        }
        AcpSinkImpl *sink = cand;

        HRESULT ahr = E_FAIL;
        ComBox<ITfContextOwnerCompositionSink_> ocs;
        auto *acp_h = acp.detach();
        {
            tt::UnwindUndo sink_guard(sink, [](void *p) { static_cast<AcpSinkImpl *>(p)->Release(); });
            {
                tt::UnwindUndo acp_guard(acp_h, unref_com_holder<ITextStoreACP_>);
                if (acp_h && tt_probe_com_iface(acp_h->ptr, 5, true)) {
                    GUID g_sink = IID_ITextStoreACPSink_;
                    {
                        tt::AppCall app;
                        ahr = acp_h->ptr->AdviseSink(g_sink, sink, TS_AS_ALL_SINKS_);
                    }
                    if (ahr >= 0) {
                        void *q = nullptr;
                        if (ctf_qi_local(acp_h->ptr, IID_ITfContextOwnerCompositionSink_, &q) == S_OK && q) {
                            auto *os = (ITfContextOwnerCompositionSink_ *)q;
                            if (tt_probe_com_iface(os, 6, true)) ocs = adopt_com(os);
                            else com_safe_release(os);
                        }
                    }
                }
                acp_guard.end();
            }
            unref_com_holder<ITextStoreACP_>(acp_h);
            sink_guard.end();
        }
        sink->Release();
        if (ahr < 0) {
            ocs.reset();
            AcpSinkImpl *drop = nullptr;
            pthread_mutex_lock(&lock_);
            if (acp_sink_ == sink) {
                drop = acp_sink_;
                acp_sink_ = nullptr;
                store_advised_ = false;
            }
            pthread_mutex_unlock(&lock_);
            if (drop) {
                drop->detach_ctx();
                drop->Release();
            }
        } else if (ocs) {
            ComBox<ITfContextOwnerCompositionSink_> drop_ocs;
            pthread_mutex_lock(&lock_);
            if (store_advised_) {
                drop_ocs = std::move(owner_comp_sink_);
                owner_comp_sink_ = std::move(ocs);
            } else {
                drop_ocs = std::move(ocs);
            }
            pthread_mutex_unlock(&lock_);
            drop_ocs.reset();
        }
        return ahr;
    }

    static void drain_pending_sessions_elems(std::deque<PendingSessionEntry> &q)
    {
        while (!q.empty()) {
            auto *pes_h = q.front().pes.detach();
            q.pop_front();
            unref_com_holder<ITfEditSession_>(pes_h);
        }
    }
    static void drain_pending_sessions(void *p)
    {
        auto *q = static_cast<std::deque<PendingSessionEntry> *>(p);
        if (!q) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo rearm(q, drain_pending_sessions);
            drain_pending_sessions_elems(*q);
            rearm.end();
        } else {
            for (auto &e : *q) (void)e.pes.detach();
        }
        delete q;
    }

    void unadvise_text_store(bool call_unadvise = true)
    {
        ComBox<ITextStoreACP_> acp;
        ComBox<ITfContextOwnerCompositionSink_> ocs;
        CompositionImpl *drop_comp = nullptr;
        AcpSinkImpl *sink = nullptr;
        bool was_advised = false;
        constexpr size_t ps_chunk = sizeof(PendingSessionEntry) > 512u ? sizeof(PendingSessionEntry) : 512u;
        auto *drop_pending = tt::try_alloc_probe(sizeof(std::deque<PendingSessionEntry>) + ps_chunk + 16u * sizeof(void *))
            ? new (std::nothrow) std::deque<PendingSessionEntry>() : nullptr;
        pthread_mutex_lock(&lock_);
        acp = std::move(text_store_);
        ocs = std::move(owner_comp_sink_);
        if (drop_pending) drop_pending->swap(pending_sessions_);
        ime_queue_.clear();
        ime_clear_pending_ = false;
        ime_sess_pending_ = false;
        wl_ime_.active = false;
        drop_comp = wl_ime_.comp;
        wl_ime_.comp = nullptr;
        has_cached_cursor_rc_ = false;
        sink = acp_sink_;
        was_advised = store_advised_;
        acp_sink_ = nullptr;
        store_advised_ = false;
        pthread_mutex_unlock(&lock_);
        if (sink) sink->detach_ctx();

        auto *acp_h = acp.detach();
        auto *ocs_h = ocs.detach();
        tt::UnwindUndo sink_guard(sink, [](void *p) { if (p) static_cast<AcpSinkImpl *>(p)->Release(); });
        tt::UnwindUndo acp_guard(acp_h, unref_com_holder<ITextStoreACP_>);
        tt::UnwindUndo ocs_guard(ocs_h, unref_com_holder<ITfContextOwnerCompositionSink_>);
        tt::UnwindUndo comp_guard(drop_comp, [](void *p) { if (p) release_composition(static_cast<CompositionImpl *>(p)); });
        tt::UnwindUndo pend_guard(drop_pending, drain_pending_sessions);

        if (drop_pending) {
            drain_pending_sessions_elems(*drop_pending);
            pend_guard.end();
            delete drop_pending;
        } else {
            pend_guard.end();
            for (;;) {
                ComHolder<ITfEditSession_> *pes_h = nullptr;
                bool has = false;
                pthread_mutex_lock(&lock_);
                if (!pending_sessions_.empty()) {
                    pes_h = pending_sessions_.front().pes.detach();
                    pending_sessions_.pop_front();
                    has = true;
                }
                pthread_mutex_unlock(&lock_);
                if (!has) break;
                unref_com_holder<ITfEditSession_>(pes_h);
            }
        }
        comp_guard.end();
        release_composition(drop_comp);
        ocs_guard.end();
        unref_com_holder<ITfContextOwnerCompositionSink_>(ocs_h);
        if (acp_h && call_unadvise && was_advised && sink && tt_probe_com_iface(acp_h->ptr, 5, true)) {
            tt::AppCall app;
            acp_h->ptr->UnadviseSink(sink);
        }
        acp_guard.end();
        unref_com_holder<ITextStoreACP_>(acp_h);
        sink_guard.end();
        if (sink) sink->Release();
    }

    struct SessionUndo {
        ContextImpl *ctx;
        TfEditCookie prev_cookie;
        bool prev_in_write;
        TfClientId prev_write_tid;
        ComBox<ITfEditSession_> pes;
        static void run(void *p)
        {
            if (!p) return;
            auto *u = static_cast<SessionUndo *>(p);
            ContextImpl *c = u->ctx;
            ComBox<ITfEditSession_> drop = std::move(u->pes);
            pthread_mutex_lock(&c->lock_);
            c->active_cookie_ = u->prev_cookie;
            c->in_write_session_ = u->prev_in_write;
            c->write_tid_ = u->prev_write_tid;
            pthread_mutex_unlock(&c->lock_);
            delete u;
            drop.reset();
            c->Release();
        }
    };

    struct PendingUndo {
        ContextImpl *ctx;
        uint64_t seq;
        ComBox<ITextStoreACP_> acp;
        static void run(void *p)
        {
            if (!p) return;
            auto *u = static_cast<PendingUndo *>(p);
            ContextImpl *c = u->ctx;
            uint64_t seq = u->seq;
            ComBox<ITextStoreACP_> drop_acp = std::move(u->acp);
            ComBox<ITfEditSession_> leftover;
            pthread_mutex_lock(&c->lock_);
            for (auto it = c->pending_sessions_.begin(); it != c->pending_sessions_.end(); ++it) {
                if (it->seq == seq) {
                    leftover = std::move(it->pes);
                    c->pending_sessions_.erase(it);
                    break;
                }
            }
            pthread_mutex_unlock(&c->lock_);
            delete u;
            tt::UnwindUndo ctx_u(c, [](void *x) { if (x && !tt_unwind_ending) static_cast<ContextImpl *>(x)->Release(); });
            auto *acp_h = drop_acp.detach();
            tt::UnwindUndo acp_u(acp_h, [](void *x) { if (x && !tt_unwind_ending) unref_com_holder<ITextStoreACP_>(x); });
            leftover.reset();
            acp_u.end();
            unref_com_holder<ITextStoreACP_>(acp_h);
            ctx_u.end();
            c->Release();
        }
    };

    void notify_end_edit(TfEditCookie cookie)
    {
        auto list = sinks_.snapshot(IID_ITfTextEditSink_);
        if (list.empty()) return;
        EditRecordImpl *rec = new (std::nothrow) EditRecordImpl(FALSE);
        auto *su = new (std::nothrow) SinkListUndo();
        if (!su) {
            for (IUnknown *u : list) com_safe_release(u);
            if (rec) rec->Release();
            return;
        }
        su->list = std::move(list);
        su->extra = rec;
        tt::UnwindUndo guard(su, SinkListUndo::run);
        while (su->idx < su->list.size()) {
            IUnknown *u = su->list[su->idx];
            if (tt_probe_com_iface(u, 4, true)) {
                tt::AppCall app;
                ((ITfTextEditSink_ *)u)->OnEndEdit(this, cookie, rec);
            }
            su->idx++;
            com_safe_release(u);
        }
        su->drain();
        guard.end();
        delete su;
    }

    HRESULT on_lock_granted(DWORD dwLockFlags)
    {
        auto *u = new (std::nothrow) SessionUndo{ this, 0, false, 0, {} };
        if (!u) return E_OUTOFMEMORY;
        AddRef();
        tt::UnwindUndo guard(nullptr, SessionUndo::run);

        TfClientId tid = 0;
        TfEditCookie cookie = 0;
        bool write = (dwLockFlags & TS_LF_READWRITE_) == TS_LF_READWRITE_;
        pthread_mutex_lock(&lock_);
        for (auto it = pending_sessions_.begin(); it != pending_sessions_.end(); ++it) {
            bool need_write = (it->lock_flags & TS_LF_READWRITE_) == TS_LF_READWRITE_;
            if (need_write && !write) continue;
            u->pes = std::move(it->pes);
            tid = it->tid;
            pending_sessions_.erase(it);
            break;
        }
        u->prev_cookie = active_cookie_;
        u->prev_in_write = in_write_session_;
        u->prev_write_tid = write_tid_;
        cookie = next_cookie_++;
        if (cookie == 0) cookie = next_cookie_++;
        active_cookie_ = cookie;
        if (write) {
            in_write_session_ = true;
            write_tid_ = tid;
        }
        guard.held(u);
        pthread_mutex_unlock(&lock_);

        HRESULT hr = S_OK;
        if (u->pes) {
            if (tt_probe_com_iface(u->pes.get(), 4, true)) {
                tt::AppCall app;
                hr = u->pes->DoEditSession(cookie);
            }
            if (write) notify_end_edit(cookie);
        }

        guard.back();
        guard.end();
        SessionUndo::run(u);
        return hr;
    }

    HRESULT on_status_change(DWORD)
    {
        ComBox<ITextStoreACP_> acp = retain_text_store();
        if (!acp) return S_OK;
        ITextStoreACP_ *ptr = acp.get();
        auto *h = acp.detach();
        tt::UnwindUndo acp_guard(h, unref_com_holder<ITextStoreACP_>);
        HRESULT lock_hr = S_OK;
        if (tt_probe_com_iface(ptr, 6, true)) {
            tt::AppCall app;
            ptr->RequestLock(TS_LF_READ_, &lock_hr);
        }
        acp_guard.end();
        unref_com_holder<ITextStoreACP_>(h);
        return S_OK;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_ITfContext_) iface = static_cast<ITfContext_ *>(this);
        else if (g == IID_ITfSource_) iface = static_cast<ITfSource_ *>(&source_tearoff_);
        else if (g == IID_ITfCompartmentMgr_ && comp_mgr_) iface = static_cast<ITfCompartmentMgr_ *>(&comp_tearoff_);
        else if (g == IID_ITfContextComposition_ || g == IID_ITfContextOwnerCompositionServices_) iface = static_cast<ITfContextOwnerCompositionServices_ *>(&comp_svc_tearoff_);
        else if (g == IID_ITfContextOwnerServices_) iface = static_cast<ITfContextOwnerServices_ *>(&owner_svc_tearoff_);
        else if (g == IID_ITfInsertAtSelection_) iface = static_cast<ITfInsertAtSelection_ *>(&insert_tearoff_);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<ITfContext_ *>(this));
    }

    HRESULT WINAPI RequestEditSession(TfClientId tid, ITfEditSession_ *pes, DWORD dwFlags, HRESULT *phrSession) override
    {
        if (!phrSession || !tt_mem_writable(phrSession, sizeof(HRESULT))) return E_INVALIDARG;
        if (!pes || !tt_probe_com_iface(pes, 4, true) || (dwFlags & 0x6u) == 0) {
            *phrSession = E_FAIL;
            return E_INVALIDARG;
        }
        tt::SelfPin<ContextImpl> self_pin(this);
        bool write = (dwFlags & 0x6u) == 0x6u;
        ComBox<ITextStoreACP_> acp = retain_text_store();
        if (acp) {
            ITextStoreACP_ *acp_ptr = acp.get();
            auto *acp_h = acp.detach();
            tt::UnwindUndo acp_guard(acp_h, unref_com_holder<ITextStoreACP_>);
            if (write && tt_probe_com_iface(acp_ptr, 7, true)) {
                TS_STATUS_ st{};
                HRESULT shr = S_OK;
                {
                    tt::AppCall app;
                    shr = acp_ptr->GetStatus(&st);
                }
                if (shr == S_OK && (st.dwDynamicFlags & TS_SD_READONLY_)) {
                    acp_guard.end();
                    unref_com_holder<ITextStoreACP_>(acp_h);
                    HRESULT ro_hr = TS_E_READONLY_;
                    return ctf_poke(phrSession, ro_hr) ? S_OK : E_POINTER;
                }
            }
            ComBox<ITfEditSession_> pes_box = retain_com(pes, 4);
            if (!pes_box) {
                acp_guard.end();
                unref_com_holder<ITextStoreACP_>(acp_h);
                HRESULT ef = E_FAIL;
                ctf_poke(phrSession, ef);
                return E_OUTOFMEMORY;
            }
            auto *pu = new (std::nothrow) PendingUndo{ this, 0, {} };
            if (!pu) {
                acp_guard.end();
                unref_com_holder<ITextStoreACP_>(acp_h);
                HRESULT ef = E_FAIL;
                ctf_poke(phrSession, ef);
                return E_OUTOFMEMORY;
            }
            acp_guard.end();
            pu->acp = ComBox<ITextStoreACP_>(acp_h);
            AddRef();
            tt::UnwindUndo pending_guard(nullptr, PendingUndo::run);

            DWORD lock_flags = (dwFlags & 0x6u) | ((dwFlags & 0x1u) ? TS_LF_SYNC_ : 0u);
            pthread_mutex_lock(&lock_);
            if (!ctf_deque_can_push(pending_sessions_)) {
                pending_guard.held(pu);
                pthread_mutex_unlock(&lock_);
                pes_box.reset();
                pending_guard.end();
                PendingUndo::run(pu);
                HRESULT ef = E_FAIL;
                ctf_poke(phrSession, ef);
                return E_OUTOFMEMORY;
            }
            pu->seq = ++pending_seq_;
            pending_sessions_.push_back(PendingSessionEntry{ pu->seq, tid, lock_flags, std::move(pes_box) });
            pending_guard.held(pu);
            pthread_mutex_unlock(&lock_);

            HRESULT lock_hr = E_FAIL;
            HRESULT req_hr = E_FAIL;
            if (tt_probe_com_iface(pu->acp.get(), 6, true)) {
                tt::AppCall app;
                req_hr = pu->acp.get()->RequestLock(lock_flags, &lock_hr);
            }
            pending_guard.back();
            pending_guard.end();
            if (req_hr >= 0 && lock_hr == TS_S_ASYNC_) {
                ComBox<ITextStoreACP_> drop_acp = std::move(pu->acp);
                delete pu;
                drop_acp.reset();
                Release();
            } else {
                PendingUndo::run(pu);
            }
            return ctf_poke(phrSession, lock_hr) ? S_OK : E_POINTER;
        }

        auto *u = new (std::nothrow) SessionUndo{ this, 0, false, 0, {} };
        if (!u) {
            HRESULT ef = E_FAIL;
            ctf_poke(phrSession, ef);
            return E_OUTOFMEMORY;
        }
        AddRef();
        tt::UnwindUndo guard(nullptr, SessionUndo::run);

        TfEditCookie cookie = 0;
        pthread_mutex_lock(&lock_);
        u->prev_cookie = active_cookie_;
        u->prev_in_write = in_write_session_;
        u->prev_write_tid = write_tid_;
        cookie = next_cookie_++;
        if (cookie == 0) cookie = next_cookie_++;
        active_cookie_ = cookie;
        if (write) {
            in_write_session_ = true;
            write_tid_ = tid;
        }
        guard.held(u);
        pthread_mutex_unlock(&lock_);

        /* Invoke guest COM callback outside lock. */
        HRESULT sess_hr = S_OK;
        {
            tt::AppCall app;
            sess_hr = pes->DoEditSession(cookie);
        }
        if (write) notify_end_edit(cookie);

        guard.back();
        guard.end();
        SessionUndo::run(u);
        return ctf_poke(phrSession, sess_hr) ? S_OK : E_POINTER;
    }

    HRESULT WINAPI InWriteSession(TfClientId tid, BOOL *pfWriteSession) override
    {
        if (!pfWriteSession || !tt_mem_writable(pfWriteSession, sizeof(BOOL))) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        BOOL res = (in_write_session_ && write_tid_ == tid) ? TRUE : FALSE;
        pthread_mutex_unlock(&lock_);
        *pfWriteSession = res;
        return S_OK;
    }

    HRESULT WINAPI GetSelection(TfEditCookie ec, ULONG ulIndex, ULONG ulCount, TF_SELECTION_ *pSelection, ULONG *pcFetched) override
    {
        if (!pcFetched || !tt_mem_writable(pcFetched, sizeof(ULONG))) return E_INVALIDARG;
        *pcFetched = 0;
        if (!is_valid_cookie(ec)) return TF_E_NOLOCK_;
        if (ulCount == 0) return S_OK;
        size_t bytes = 0;
        if (!pSelection || __builtin_mul_overflow((size_t)ulCount, sizeof(TF_SELECTION_), &bytes) ||
            !tt_mem_writable(pSelection, bytes))
            return E_INVALIDARG;
        tt::SelfPin<ContextImpl> self_pin(this);
        ComBox<ITextStoreACP_> acp = retain_text_store();
        if (!acp) return S_OK;
        auto *ah = acp.detach();
        size_t arr_bytes = 0, stage_bytes = 0;
        if (__builtin_mul_overflow((size_t)ulCount, sizeof(TS_SELECTION_ACP_), &arr_bytes) ||
            __builtin_add_overflow(sizeof(ULONG) + alignof(TS_SELECTION_ACP_), arr_bytes, &stage_bytes)) {
            unref_com_holder<ITextStoreACP_>(ah);
            return E_OUTOFMEMORY;
        }
        auto *raw_st = static_cast<uint8_t *>(tt_heap_alloc(stage_bytes, true));
        if (!raw_st) { unref_com_holder<ITextStoreACP_>(ah); return E_OUTOFMEMORY; }
        tt::UnwindUndo st_guard(raw_st, tt_heap_free);
        auto *fetched_p = reinterpret_cast<ULONG *>(raw_st);
        size_t arr_off = (sizeof(ULONG) + alignof(TS_SELECTION_ACP_) - 1u) & ~(alignof(TS_SELECTION_ACP_) - 1u);
        auto *tmp = reinterpret_cast<TS_SELECTION_ACP_ *>(raw_st + arr_off);
        HRESULT hr = S_OK;
        {
            tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
            if (tt_probe_com_iface(ah->ptr, 9, true)) {
                tt::AppCall app;
                hr = ah->ptr->GetSelection(ulIndex, ulCount, tmp, fetched_p);
            }
            acp_guard.end();
        }
        unref_com_holder<ITextStoreACP_>(ah);
        if (hr < 0) { st_guard.end(); tt_heap_free(raw_st); return hr; }
        ULONG fetched = *fetched_p;
        if (fetched > ulCount) fetched = ulCount;
        TF_SELECTION_ *sel_out = fetched ? static_cast<TF_SELECTION_ *>(calloc(fetched, sizeof(TF_SELECTION_))) : nullptr;
        if (fetched && !sel_out) { st_guard.end(); tt_heap_free(raw_st); return E_OUTOFMEMORY; }
        for (ULONG i = 0; i < fetched; i++) {
            auto *r = new (std::nothrow) RangeImpl(this, tmp[i].acpStart, tmp[i].acpEnd);
            if (!r) {
                for (ULONG j = 0; j < i; j++) sel_out[j].range->Release();
                free(sel_out);
                st_guard.end();
                tt_heap_free(raw_st);
                return E_OUTOFMEMORY;
            }
            sel_out[i].range = r;
            sel_out[i].style.ase = tmp[i].style.ase;
            sel_out[i].style.fInterimChar = tmp[i].style.fInterimChar;
        }
        st_guard.end();
        tt_heap_free(raw_st);
        if ((fetched > 0 && !tt_poke_copy(pSelection, sel_out, (size_t)fetched * sizeof(TF_SELECTION_))) ||
            !ctf_poke(pcFetched, fetched)) {
            TF_SELECTION_ zero_sel {};
            for (ULONG j = 0; j < fetched; j++) {
                tt_poke_copy(&pSelection[j], &zero_sel, sizeof zero_sel);
                sel_out[j].range->Release();
            }
            free(sel_out);
            return E_POINTER;
        }
        free(sel_out);
        return S_OK;
    }
    HRESULT WINAPI SetSelection(TfEditCookie ec, ULONG ulCount, const TF_SELECTION_ *pSelection) override
    {
        if (!is_valid_cookie(ec)) return TF_E_NOLOCK_;
        if (ulCount == 0) return S_OK;
        size_t bytes = 0;
        if (!pSelection || __builtin_mul_overflow((size_t)ulCount, sizeof(TF_SELECTION_), &bytes) ||
            !tt_mem_readable(pSelection, bytes))
            return E_INVALIDARG;
        size_t snap_bytes = 0, arr_bytes = 0, stage_bytes = 0;
        struct SetSelHdr { GUID iid; void *q; LONG start; LONG len; };
        if (__builtin_mul_overflow((size_t)ulCount, sizeof(TF_SELECTION_), &snap_bytes) ||
            __builtin_mul_overflow((size_t)ulCount, sizeof(TS_SELECTION_ACP_), &arr_bytes) ||
            __builtin_add_overflow(sizeof(SetSelHdr) + alignof(TS_SELECTION_ACP_), arr_bytes, &stage_bytes))
            return E_OUTOFMEMORY;
        auto *sel_snap = static_cast<TF_SELECTION_ *>(malloc(snap_bytes));
        if (!sel_snap) return E_OUTOFMEMORY;
        tt::UnwindUndo snap_guard(sel_snap, free);
        if (!tt_peek_copy(sel_snap, pSelection, snap_bytes)) {
            snap_guard.end();
            free(sel_snap);
            return E_INVALIDARG;
        }
        tt::SelfPin<ContextImpl> self_pin(this);
        ComBox<ITextStoreACP_> acp = retain_text_store();
        if (!acp) { snap_guard.end(); free(sel_snap); return S_OK; }
        auto *raw_st = static_cast<uint8_t *>(tt_heap_alloc(stage_bytes, true));
        if (!raw_st) { snap_guard.end(); free(sel_snap); return E_OUTOFMEMORY; }
        tt::UnwindUndo st_guard(raw_st, tt_heap_free);
        auto *hdr = reinterpret_cast<SetSelHdr *>(raw_st);
        size_t arr_off = (sizeof(SetSelHdr) + alignof(TS_SELECTION_ACP_) - 1u) & ~(alignof(TS_SELECTION_ACP_) - 1u);
        auto *tmp = reinterpret_cast<TS_SELECTION_ACP_ *>(raw_st + arr_off);
        auto *acp_h = acp.detach();
        tt::UnwindUndo acp_guard(acp_h, unref_com_holder<ITextStoreACP_>);
        HRESULT hr = S_OK;
        for (ULONG i = 0; i < ulCount; i++) {
            LONG start = 0, len = 0;
            if (sel_snap[i].range) {
                if (!tt_probe_com_iface(sel_snap[i].range, 3, true)) { hr = E_INVALIDARG; goto done; }
                hdr->iid = IID_ITfRangeACP_;
                hdr->q = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                {
                    tt::AppCall app;
                    qhr = sel_snap[i].range->QueryInterface(hdr->iid, &hdr->q);
                }
                if (qhr == S_OK && hdr->q) {
                    auto *ra = (ITfRangeACP_ *)hdr->q;
                    hdr->start = 0;
                    hdr->len = 0;
                    {
                        tt::UnwindUndo ra_guard(ra, [](void *p) { com_safe_release(static_cast<ITfRangeACP_ *>(p)); });
                        if (tt_probe_com_iface(ra, 26, true)) {
                            tt::AppCall app;
                            ra->GetExtent(&hdr->start, &hdr->len);
                        }
                        ra_guard.end();
                    }
                    start = hdr->start;
                    len = hdr->len;
                    com_safe_release(ra);
                }
            }
            LONG acp_end = 0;
            if (start < 0 || len < 0 || __builtin_add_overflow(start, len, &acp_end)) {
                hr = E_INVALIDARG;
                goto done;
            }
            tmp[i].acpStart = start;
            tmp[i].acpEnd = acp_end;
            tmp[i].style.ase = sel_snap[i].style.ase;
            tmp[i].style.fInterimChar = sel_snap[i].style.fInterimChar;
        }
        if (tt_probe_com_iface(acp_h->ptr, 10, true)) {
            tt::AppCall app;
            hr = acp_h->ptr->SetSelection(ulCount, tmp);
        }
    done:
        acp_guard.end();
        unref_com_holder<ITextStoreACP_>(acp_h);
        st_guard.end();
        tt_heap_free(raw_st);
        snap_guard.end();
        free(sel_snap);
        return hr;
    }
    HRESULT WINAPI GetStart(TfEditCookie ec, ITfRange_ **ppStart) override
    {
        if (!ppStart || !tt_mem_writable(ppStart, sizeof(void *))) return E_INVALIDARG;
        *ppStart = nullptr;
        if (!is_valid_cookie(ec)) return TF_E_NOLOCK_;
        auto *r = new (std::nothrow) RangeImpl(this, 0, 0);
        if (!r) return E_OUTOFMEMORY;
        *ppStart = r;
        return S_OK;
    }
    HRESULT WINAPI GetEnd(TfEditCookie ec, ITfRange_ **ppEnd) override
    {
        if (!ppEnd || !tt_mem_writable(ppEnd, sizeof(void *))) return E_INVALIDARG;
        *ppEnd = nullptr;
        if (!is_valid_cookie(ec)) return TF_E_NOLOCK_;
        tt::SelfPin<ContextImpl> self_pin(this);
        LONG end_pos = 0;
        ComBox<ITextStoreACP_> acp = retain_text_store();
        if (acp) {
            auto *ep = static_cast<LONG *>(tt_heap_alloc(sizeof(LONG), true));
            if (!ep) return E_OUTOFMEMORY;
            tt::UnwindUndo ep_guard(ep, tt_heap_free);
            auto *ah = acp.detach();
            {
                tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
                if (tt_probe_com_iface(ah->ptr, 24, true)) {
                    tt::AppCall app;
                    ah->ptr->GetEndACP(ep);
                }
                acp_guard.end();
            }
            unref_com_holder<ITextStoreACP_>(ah);
            end_pos = *ep;
            ep_guard.end();
            tt_heap_free(ep);
        }
        auto *r = new (std::nothrow) RangeImpl(this, end_pos, end_pos);
        if (!r) return E_OUTOFMEMORY;
        ITfRange_ *out_r = r;
        if (!ctf_poke(ppEnd, out_r)) { r->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetActiveView(ITfContextView_ **ppView) override
    {
        if (!ppView || !tt_mem_writable(ppView, sizeof(void *))) return E_INVALIDARG;
        *ppView = nullptr;
        return S_FALSE;
    }
    HRESULT WINAPI EnumViews(IEnumTfContextViews_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        auto *e = new (std::nothrow) TfObjEnum<IEnumTfContextViews_, ITfContextView_, &IID_IEnumTfContextViews_>({});
        if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }
    HRESULT WINAPI GetStatus(TF_STATUS_ *pdcs) override
    {
        if (!pdcs || !tt_mem_writable(pdcs, sizeof(TF_STATUS_))) return E_INVALIDARG;
        pdcs->dwDynamicFlags = 0;
        pdcs->dwStaticFlags = 0;
        return S_OK;
    }
    HRESULT WINAPI GetProperty(const GUID &guidProp, ITfProperty_ **ppProp) override;
    HRESULT WINAPI GetAppProperty(const GUID &guidProp, ITfReadOnlyProperty_ **ppProp) override;
    HRESULT WINAPI TrackProperties(const GUID **prgProp, ULONG cProp, const GUID **prgAppProp, ULONG cAppProp, ITfReadOnlyProperty_ **ppProperty) override;
    HRESULT WINAPI EnumProperties(IEnumTfProperties_ **ppEnum) override;
    HRESULT WINAPI GetDocumentMgr(ITfDocumentMgr_ **ppDm) override;
    HRESULT WINAPI CreateRangeBackup(TfEditCookie ec, ITfRange_ *pRange, ITfRangeBackup_ **ppBackup) override;

    void unregister_composition_locked(CompositionImpl *c);
    void unregister_property_locked(PropertyImpl *p, bool app_prop, const GUID &g);
    TfEditCookie current_active_cookie()
    {
        pthread_mutex_lock(&lock_);
        TfEditCookie c = active_cookie_;
        pthread_mutex_unlock(&lock_);
        return c;
    }
};

class DocumentMgrImpl final : public ITfDocumentMgr_ {
    LONG refs_ = 1;
    ThreadMgrImpl *tm_ = nullptr; /* weak back-pointer guarded by g_dm_ctx_lock (breaks tm <-> dm cycle) */
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ComBox<ITfContext_> stack_[2]; /* [0] = top, [1] = base when 2 pushed */
    ComBox<ITfContext_> initial_ctx_; /* default context returned by GetTop/GetBase before first Push */
    bool initialized_ = false; /* true after first Push; Pop(TF_POPF_ALL) leaves GetTop/GetBase == NULL */
    std::vector<ContextImpl *> owned_ctxs_; /* guarded by g_dm_ctx_lock */
    SinkTable sinks_;
    CompartmentMgrImpl *comp_mgr_ = nullptr;
    SourceTearOff<DocumentMgrImpl> source_tearoff_;
    CompartmentMgrTearOff<DocumentMgrImpl> comp_tearoff_;

public:
    explicit DocumentMgrImpl(ThreadMgrImpl *tm);
    ~DocumentMgrImpl();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    void clear_tm_locked() { tm_ = nullptr; }
    ThreadMgrImpl *lock_tm();

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override;

    void register_ctx_locked(ContextImpl *c)
    {
        if (tt::try_vec_grow(owned_ctxs_, owned_ctxs_.size() + 1u))
            owned_ctxs_.push_back(c);
    }
    void unregister_ctx_locked(ContextImpl *c)
    {
        owned_ctxs_.erase(std::remove(owned_ctxs_.begin(), owned_ctxs_.end(), c), owned_ctxs_.end());
    }
    ContextImpl *find_owned_ctx(ITfContext_ *pic)
    {
        ContextImpl *found = nullptr;
        pthread_mutex_lock(&g_dm_ctx_lock);
        for (ContextImpl *c : owned_ctxs_) {
            if (static_cast<ITfContext_ *>(c) == pic) {
                found = c;
                break;
            }
        }
        pthread_mutex_unlock(&g_dm_ctx_lock);
        return found;
    }
    ContextImpl *get_top_ctx_impl()
    {
        ComBox<ITfContext_> top;
        pthread_mutex_lock(&lock_);
        top = stack_[0];
        pthread_mutex_unlock(&lock_);
        if (!top) return nullptr;
        ContextImpl *found = nullptr;
        pthread_mutex_lock(&g_dm_ctx_lock);
        for (ContextImpl *c : owned_ctxs_) {
            if (static_cast<ITfContext_ *>(c) == top.get() && c->try_addref()) {
                found = c;
                break;
            }
        }
        pthread_mutex_unlock(&g_dm_ctx_lock);
        return found;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_ITfDocumentMgr_) iface = static_cast<ITfDocumentMgr_ *>(this);
        else if (g == IID_ITfSource_) iface = static_cast<ITfSource_ *>(&source_tearoff_);
        else if (g == IID_ITfCompartmentMgr_ && comp_mgr_) iface = static_cast<ITfCompartmentMgr_ *>(&comp_tearoff_);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<ITfDocumentMgr_ *>(this));
    }

    HRESULT WINAPI CreateContext(TfClientId tidOwner, DWORD dwFlags, IUnknown *punk,
                                 ITfContext_ **ppic, TfEditCookie *pecTextStore) override
    {
        (void)dwFlags;
        if (!ppic || !tt_mem_writable(ppic, sizeof(void *))) return E_INVALIDARG;
        *ppic = nullptr;
        if (!pecTextStore || !tt_mem_writable(pecTextStore, sizeof(TfEditCookie))) return E_INVALIDARG;
        *pecTextStore = 0;

        tt::SelfPin<DocumentMgrImpl> self_pin(this);
        ComBox<ITextStoreACP_> acp_box;
        if (punk) {
            if (!tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
            void *q = nullptr;
            HRESULT qhr = ctf_qi_local(punk, IID_ITextStoreACP_, &q);
            if (qhr != S_OK || !q)
                qhr = ctf_qi_local(punk, IID_ITextStoreACP2_, &q);
            if (qhr == S_OK && q) {
                auto *acp = (ITextStoreACP_ *)q;
                if (!tt_probe_com_iface(acp, 5, true)) {
                    com_safe_release(acp);
                    return E_INVALIDARG;
                }
                acp_box = adopt_com(acp);
                if (!acp_box) return E_OUTOFMEMORY;
            }
        }

        constexpr size_t ctx_probe = sizeof(ContextImpl) + 2u * (512u + 32u * sizeof(void *));
        ContextImpl *ctx = tt::try_alloc_probe(ctx_probe) ? new (std::nothrow) ContextImpl(tidOwner, this, std::move(acp_box), nullptr) : nullptr;
        if (!ctx) return E_OUTOFMEMORY;
        ITfContext_ *out_c = ctx;
        TfEditCookie ec_out = punk ? 1 : 0;
        if (!ctf_poke(ppic, out_c) || !ctf_poke(pecTextStore, ec_out)) {
            ITfContext_ *z = nullptr;
            ctf_poke(ppic, z);
            ctx->Release();
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI Push(ITfContext_ *pic) override;
    HRESULT WINAPI Pop(DWORD dwFlags) override;

    HRESULT WINAPI GetTop(ITfContext_ **ppic) override
    {
        if (!ppic || !tt_mem_writable(ppic, sizeof(void *))) return E_INVALIDARG;
        *ppic = nullptr;
        ComBox<ITfContext_> c;
        pthread_mutex_lock(&lock_);
        c = stack_[0] ? stack_[0] : (!initialized_ ? initial_ctx_ : ComBox<ITfContext_>{});
        pthread_mutex_unlock(&lock_);
        if (c) {
            ITfContext_ *p = c.get();
            com_safe_addref(p);
            if (!ctf_poke(ppic, p)) { com_safe_release(p); return E_POINTER; }
        }
        return S_OK;
    }

    HRESULT WINAPI GetBase(ITfContext_ **ppic) override
    {
        if (!ppic || !tt_mem_writable(ppic, sizeof(void *))) return E_INVALIDARG;
        *ppic = nullptr;
        ComBox<ITfContext_> c;
        pthread_mutex_lock(&lock_);
        c = stack_[1] ? stack_[1] : (stack_[0] ? stack_[0] : (!initialized_ ? initial_ctx_ : ComBox<ITfContext_>{}));
        pthread_mutex_unlock(&lock_);
        if (c) {
            ITfContext_ *p = c.get();
            com_safe_addref(p);
            if (!ctf_poke(ppic, p)) { com_safe_release(p); return E_POINTER; }
        }
        return S_OK;
    }

    HRESULT WINAPI EnumContexts(IEnumTfContexts_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        ComBox<ITfContext_> c0, c1;
        pthread_mutex_lock(&lock_);
        c0 = stack_[0];
        c1 = stack_[1];
        pthread_mutex_unlock(&lock_);
        std::vector<ITfContext_ *> list;
        if (c0) list.push_back(c0.get());
        if (c1) list.push_back(c1.get());
        auto *e = new (std::nothrow) TfObjEnum<IEnumTfContexts_, ITfContext_, &IID_IEnumTfContexts_>(list);
        if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }
};

/* Preserved key entry for ITfKeystrokeMgr */
struct PreservedKeyEntry {
    TfClientId tid = 0;
    GUID guid {};
    TF_PRESERVEDKEY_ key {};
    std::u16string desc;
};

struct KeyEventSinkEntry {
    TfClientId tid = 0;
    ComBox<ITfKeyEventSink_> sink;
};

class CandidateStringImpl final : public tt::Com<CandidateStringImpl, ITfCandidateString_> {
    std::u16string text_;
    ULONG index_;
public:
    CandidateStringImpl(std::u16string text, ULONG index) : text_(std::move(text)), index_(index) { obj_inc(); }
    ~CandidateStringImpl() { obj_dec(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfCandidateString_ });
    }
    HRESULT WINAPI GetString(BSTR *pbstr) override
    {
        if (!pbstr || !tt_mem_writable(pbstr, sizeof(BSTR))) return E_INVALIDARG;
        *pbstr = tt_alloc_bstr(text_);
        return *pbstr ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetIndex(ULONG *pnIndex) override
    {
        if (!pnIndex || !tt_mem_writable(pnIndex, sizeof(ULONG))) return E_INVALIDARG;
        *pnIndex = index_;
        return S_OK;
    }
};

class CandidateListImpl final : public tt::Com<CandidateListImpl, ITfCandidateList_> {
    std::vector<std::u16string> items_;
public:
    explicit CandidateListImpl(std::vector<std::u16string> items) : items_(std::move(items)) { obj_inc(); }
    ~CandidateListImpl() { obj_dec(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfCandidateList_ });
    }
    HRESULT WINAPI EnumCandidates(IEnumTfCandidates_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        *ppEnum = nullptr;
        std::vector<ITfCandidateString_ *> objs;
        for (size_t i = 0; i < items_.size(); i++) {
            auto *cs = new (std::nothrow) CandidateStringImpl(items_[i], (ULONG)i);
            if (!cs) {
                for (auto *p : objs) p->Release();
                return E_OUTOFMEMORY;
            }
            objs.push_back(cs);
        }
        auto *e = new (std::nothrow) TfObjEnum<IEnumTfCandidates_, ITfCandidateString_, &IID_IEnumTfCandidates_>(objs);
        for (auto *p : objs) p->Release();
        if (!e) return E_OUTOFMEMORY;
        *ppEnum = e;
        return S_OK;
    }
    HRESULT WINAPI GetCandidate(ULONG nIndex, ITfCandidateString_ **ppCand) override
    {
        if (!ppCand || !tt_mem_writable(ppCand, sizeof(void *))) return E_INVALIDARG;
        *ppCand = nullptr;
        if (nIndex >= items_.size()) return E_INVALIDARG;
        auto *cs = new (std::nothrow) CandidateStringImpl(items_[nIndex], nIndex);
        if (!cs) return E_OUTOFMEMORY;
        *ppCand = cs;
        return S_OK;
    }
    HRESULT WINAPI GetCandidateNum(ULONG *pnCnt) override
    {
        if (!pnCnt || !tt_mem_writable(pnCnt, sizeof(ULONG))) return E_INVALIDARG;
        *pnCnt = (ULONG)items_.size();
        return S_OK;
    }
    HRESULT WINAPI SetResult(ULONG nIndex, int imcr) override
    {
        (void)imcr;
        if (nIndex >= items_.size() && !items_.empty()) return E_INVALIDARG;
        return S_OK;
    }
};

class FnReconversionImpl final : public tt::Com<FnReconversionImpl, ITfFnReconversion_> {
public:
    FnReconversionImpl() { obj_inc(); }
    ~FnReconversionImpl() { obj_dec(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfFnReconversion_ });
    }
    HRESULT WINAPI GetDisplayName(BSTR *pbstrName) override
    {
        if (!pbstrName || !tt_mem_writable(pbstrName, sizeof(BSTR))) return E_INVALIDARG;
        *pbstrName = tt_SysAllocString((const WCHAR *)u"Reconversion");
        return *pbstrName ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI QueryRange(ITfRange_ *, ITfRange_ **ppNewRange, BOOL *pfConvertable) override
    {
        if (ppNewRange && tt_mem_writable(ppNewRange, sizeof(void *))) *ppNewRange = nullptr;
        if (pfConvertable && tt_mem_writable(pfConvertable, sizeof(BOOL))) *pfConvertable = FALSE;
        return S_OK;
    }
    HRESULT WINAPI GetReconversion(ITfRange_ *pRange, ITfCandidateList_ **ppCandList) override
    {
        if (!ppCandList || !tt_mem_writable(ppCandList, sizeof(void *))) return E_INVALIDARG;
        *ppCandList = nullptr;
        if (!pRange || !tt_probe_com_iface(pRange, 4, true)) return E_INVALIDARG;
        auto *cl = new (std::nothrow) CandidateListImpl({});
        if (!cl) return E_OUTOFMEMORY;
        *ppCandList = cl;
        return S_OK;
    }
    HRESULT WINAPI Reconvert(ITfRange_ *pRange) override
    {
        if (!pRange || !tt_probe_com_iface(pRange, 4, true)) return E_INVALIDARG;
        return S_OK;
    }
};

class SystemFunctionProviderImpl final : public tt::Com<SystemFunctionProviderImpl, ITfFunctionProvider_> {
public:
    SystemFunctionProviderImpl() { obj_inc(); }
    ~SystemFunctionProviderImpl() { obj_dec(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfFunctionProvider_ });
    }
    HRESULT WINAPI GetType(GUID *pguid) override
    {
        if (!pguid || !tt_mem_writable(pguid, sizeof(GUID))) return E_INVALIDARG;
        *pguid = GUID_SYSTEM_FUNCTIONPROVIDER_;
        return S_OK;
    }
    HRESULT WINAPI GetDescription(BSTR *pbstrDesc) override
    {
        if (!pbstrDesc || !tt_mem_writable(pbstrDesc, sizeof(BSTR))) return E_INVALIDARG;
        *pbstrDesc = tt_SysAllocString((const WCHAR *)u"System Function Provider");
        return *pbstrDesc ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI GetFunction(const GUID &rguid, const GUID &riid, IUnknown **ppunk) override
    {
        if (!ppunk || !tt_mem_writable(ppunk, sizeof(void *))) return E_INVALIDARG;
        *ppunk = nullptr;
        GUID g{}, iid{};
        if (!SinkTable::read_refguid(rguid, &g) || !SinkTable::read_refguid(riid, &iid)) return E_INVALIDARG;
        if ((g == GUID_NULL_ || g == GUID_SYSTEM_FUNCTIONPROVIDER_) && iid == IID_ITfFnReconversion_) {
            auto *fn = new (std::nothrow) FnReconversionImpl();
            if (!fn) return E_OUTOFMEMORY;
            *ppunk = fn;
            return S_OK;
        }
        return E_NOINTERFACE;
    }
};

static void activate_tips_for_thread(ThreadMgrImpl *tm);
static LRESULT WINAPI msctf_cbt_hook(int code, WPARAM wp, LPARAM lp);
static void msctf_drain_retired_tms(void);

class ThreadMgrImpl final : public ITfThreadMgrEx_ {
    LONG refs_ = 1;
    DWORD thread_id_;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    LONG activate_count_ = 0;
    TfClientId client_id_ = 0;
    DWORD active_flags_ = 0;
    ComBox<ITfDocumentMgr_> focus_;
    std::vector<DocumentMgrImpl *> docs_;
    std::unordered_map<HWND, std::pair<ITfDocumentMgr_ *, ComBox<ITfDocumentMgr_>>> hwnd_focus_; /* guarded by g_dm_ctx_lock; second empty = weak owned DocumentMgrImpl */
    HANDLE cbt_hook_ = nullptr;
    std::vector<std::pair<GUID, ComBox<ITfTextInputProcessor_>>> active_tips_;
    SinkTable sinks_;
    CompartmentMgrImpl *comp_mgr_ = nullptr;

    /* KeystrokeMgr state */
    std::vector<KeyEventSinkEntry> key_sinks_;
    TfClientId fg_key_tid_ = 0;
    std::vector<PreservedKeyEntry> preserved_keys_;

    /* Single sinks */
    std::vector<std::pair<std::pair<TfClientId, GUID>, IUnknown *>> single_sinks_;

    /* Tear-offs */
    class ThreadMgrSourceTearOff final : public ITfSource_ {
        ThreadMgrImpl *owner_;
        SinkTable *table_;
    public:
        ThreadMgrSourceTearOff(ThreadMgrImpl *o, SinkTable *t) : owner_(o), table_(t) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return owner_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner_->AddRef(); }
        ULONG WINAPI Release() override { return owner_->Release(); }
        HRESULT WINAPI AdviseSink(const GUID &riid, IUnknown *punk, DWORD *pdwCookie) override
        {
            tt::SelfPin<ThreadMgrImpl> self_pin(owner_);
            GUID iid{};
            if (SinkTable::read_refguid(riid, &iid) && iid == IID_ITfUIElementSink_) {
                typedef HRESULT (WINAPI *cgat_t)(int *, int *);
                auto cgat = (cgat_t)MSCTF_CACHED_BUILTIN("ole32", "CoGetApartmentType");
                int apt = -1, qual = 0;
                if (cgat && cgat(&apt, &qual) == S_OK && apt == 1 /* APTTYPE_MTA */) {
                    if (pdwCookie && tt_mem_writable(pdwCookie, sizeof(DWORD))) *pdwCookie = TF_INVALID_COOKIE_;
                    return REGDB_E_IIDNOTREG_;
                }
            }
            return table_->advise(riid, punk, pdwCookie);
        }
        HRESULT WINAPI UnadviseSink(DWORD dwCookie) override { return table_->unadvise(dwCookie); }
    } source_tearoff_;
    CompartmentMgrTearOff<ThreadMgrImpl> comp_tearoff_;

    class SourceSingleTearOff final : public ITfSourceSingle_ {
        ThreadMgrImpl *o_;
    public:
        explicit SourceSingleTearOff(ThreadMgrImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI AdviseSingleSink(TfClientId tid, const GUID &riid, IUnknown *punk) override
        {
            if (!punk || !tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
            GUID iid;
            if (!SinkTable::read_refguid(riid, &iid)) return E_INVALIDARG;
            tt::SelfPin<ThreadMgrImpl> self_pin(o_);
            void *q = nullptr;
            HRESULT qhr = ctf_qi_local(punk, iid, &q);
            if (qhr != S_OK || !q || !tt_probe_com_iface(q, 3, true)) return CONNECT_E_NOCONNECTION_;
            IUnknown *old = nullptr;
            pthread_mutex_lock(&o_->lock_);
            for (auto &e : o_->single_sinks_) {
                if (e.first.first == tid && e.first.second == iid) {
                    old = e.second;
                    e.second = (IUnknown *)q;
                    pthread_mutex_unlock(&o_->lock_);
                    com_safe_release(old);
                    return S_OK;
                }
            }
            if (!tt::try_vec_grow(o_->single_sinks_, o_->single_sinks_.size() + 1u)) {
                pthread_mutex_unlock(&o_->lock_);
                com_safe_release((IUnknown *)q);
                return E_OUTOFMEMORY;
            }
            o_->single_sinks_.push_back({ { tid, iid }, (IUnknown *)q });
            pthread_mutex_unlock(&o_->lock_);
            return S_OK;
        }
        HRESULT WINAPI UnadviseSingleSink(TfClientId tid, const GUID &riid) override
        {
            GUID iid;
            if (!SinkTable::read_refguid(riid, &iid)) return E_INVALIDARG;
            IUnknown *old = nullptr;
            pthread_mutex_lock(&o_->lock_);
            for (auto it = o_->single_sinks_.begin(); it != o_->single_sinks_.end(); ++it) {
                if (it->first.first == tid && it->first.second == iid) {
                    old = it->second;
                    o_->single_sinks_.erase(it);
                    break;
                }
            }
            pthread_mutex_unlock(&o_->lock_);
            if (!old) return CONNECT_E_NOCONNECTION_;
            com_safe_release(old);
            return S_OK;
        }
    } source_single_tearoff_;

    class KeystrokeMgrTearOff final : public ITfKeystrokeMgr_ {
        ThreadMgrImpl *o_;
        HRESULT dispatch_key(bool is_test, bool is_down, WPARAM wp, LPARAM lp, BOOL *pfEaten)
        {
            if (!pfEaten || !tt_mem_writable(pfEaten, sizeof(BOOL))) return E_INVALIDARG;
            *pfEaten = FALSE;
            ComBox<ITfKeyEventSink_> sink;
            ComBox<ITfDocumentMgr_> focus;
            ITfContext_ *top = nullptr;
            pthread_mutex_lock(&o_->lock_);
            for (auto &e : o_->key_sinks_) {
                if (e.tid == o_->fg_key_tid_ && e.sink) {
                    sink = e.sink;
                    break;
                }
            }
            if (!sink && !o_->key_sinks_.empty())
                sink = o_->key_sinks_.front().sink;
            focus = o_->focus_;
            pthread_mutex_unlock(&o_->lock_);

            auto *sh = sink.detach();
            tt::UnwindUndo sink_guard(sh, unref_com_holder<ITfKeyEventSink_>);
            auto *fh = focus.detach();
            tt::UnwindUndo focus_guard(fh, unref_com_holder<ITfDocumentMgr_>);
            if (fh && tt_probe_com_iface(fh->ptr, 7, true)) {
                tt::AppCall app;
                fh->ptr->GetTop(&top);
            }
            tt::UnwindUndo top_guard(top, [](void *p) { com_safe_release(static_cast<ITfContext_ *>(p)); });
            focus_guard.end();
            unref_com_holder<ITfDocumentMgr_>(fh);
            HRESULT hr = S_OK;
            if (sh && tt_probe_com_iface(sh->ptr, 8, true)) {
                tt::AppCall app;
                if (is_test)
                    hr = is_down ? sh->ptr->OnTestKeyDown(top, wp, lp, pfEaten) : sh->ptr->OnTestKeyUp(top, wp, lp, pfEaten);
                else
                    hr = is_down ? sh->ptr->OnKeyDown(top, wp, lp, pfEaten) : sh->ptr->OnKeyUp(top, wp, lp, pfEaten);
            }
            top_guard.end();
            com_safe_release(top);
            sink_guard.end();
            unref_com_holder<ITfKeyEventSink_>(sh);
            return hr;
        }
    public:
        explicit KeystrokeMgrTearOff(ThreadMgrImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI AdviseKeyEventSink(TfClientId tid, ITfKeyEventSink_ *pSink, BOOL fForeground) override
        {
            if (!pSink || tid == 0 || !tt_probe_com_iface(pSink, 4, true)) return E_INVALIDARG;
            tt::SelfPin<ThreadMgrImpl> self_pin(o_);
            ComBox<ITfKeyEventSink_> box = retain_com(pSink, 4);
            if (!box) return E_OUTOFMEMORY;
            bool fire_fg = false;
            pthread_mutex_lock(&o_->lock_);
            if (tid == o_->client_id_) {
                pthread_mutex_unlock(&o_->lock_);
                return E_INVALIDARG;
            }
            for (auto &e : o_->key_sinks_) {
                if (e.tid == tid) {
                    pthread_mutex_unlock(&o_->lock_);
                    return CONNECT_E_ADVISELIMIT_;
                }
            }
            if (!tt::try_vec_grow(o_->key_sinks_, o_->key_sinks_.size() + 1u)) {
                pthread_mutex_unlock(&o_->lock_);
                return E_OUTOFMEMORY;
            }
            o_->key_sinks_.push_back({ tid, box });
            if (fForeground || o_->fg_key_tid_ == 0) {
                o_->fg_key_tid_ = tid;
                fire_fg = true;
            }
            pthread_mutex_unlock(&o_->lock_);
            if (fire_fg) {
                auto *bh = box.detach();
                tt::UnwindUndo box_guard(bh, unref_com_holder<ITfKeyEventSink_>);
                if (bh && tt_probe_com_iface(bh->ptr, 4, true)) {
                    tt::AppCall app;
                    bh->ptr->OnSetFocus(TRUE);
                }
                box_guard.end();
                unref_com_holder<ITfKeyEventSink_>(bh);
            }
            return S_OK;
        }
        HRESULT WINAPI UnadviseKeyEventSink(TfClientId tid) override
        {
            ComBox<ITfKeyEventSink_> rel;
            pthread_mutex_lock(&o_->lock_);
            for (auto it = o_->key_sinks_.begin(); it != o_->key_sinks_.end(); ++it) {
                if (it->tid == tid) {
                    rel = std::move(it->sink);
                    o_->key_sinks_.erase(it);
                    if (o_->fg_key_tid_ == tid) o_->fg_key_tid_ = 0;
                    break;
                }
            }
            pthread_mutex_unlock(&o_->lock_);
            if (!rel) return CONNECT_E_NOCONNECTION_;
            return S_OK;
        }
        HRESULT WINAPI GetForeground(GUID *pclsid) override
        {
            if (!pclsid || !tt_mem_writable(pclsid, sizeof(GUID))) return E_INVALIDARG;
            *pclsid = GUID_NULL_;
            return S_FALSE;
        }
        HRESULT WINAPI TestKeyDown(WPARAM wp, LPARAM lp, BOOL *pfEaten) override { return dispatch_key(true, true, wp, lp, pfEaten); }
        HRESULT WINAPI TestKeyUp(WPARAM wp, LPARAM lp, BOOL *pfEaten) override { return dispatch_key(true, false, wp, lp, pfEaten); }
        HRESULT WINAPI KeyDown(WPARAM wp, LPARAM lp, BOOL *pfEaten) override { return dispatch_key(false, true, wp, lp, pfEaten); }
        HRESULT WINAPI KeyUp(WPARAM wp, LPARAM lp, BOOL *pfEaten) override { return dispatch_key(false, false, wp, lp, pfEaten); }
        HRESULT WINAPI GetPreservedKey(ITfContext_ *pic, const TF_PRESERVEDKEY_ *pprekey, GUID *pguid) override
        {
            (void)pic;
            if (!pprekey || !tt_mem_readable(pprekey, sizeof(TF_PRESERVEDKEY_)) ||
                !pguid || !tt_mem_writable(pguid, sizeof(GUID)))
                return E_INVALIDARG;
            TF_PRESERVEDKEY_ pk = *pprekey;
            GUID found = GUID_NULL_;
            bool ok = false;
            pthread_mutex_lock(&o_->lock_);
            for (const auto &k : o_->preserved_keys_) {
                if (k.key.uVKey == pk.uVKey && k.key.uModifiers == pk.uModifiers) {
                    found = k.guid;
                    ok = true;
                    break;
                }
            }
            pthread_mutex_unlock(&o_->lock_);
            *pguid = found;
            return ok ? S_OK : S_FALSE;
        }
        HRESULT WINAPI IsPreservedKey(const GUID &rguid, const TF_PRESERVEDKEY_ *pprekey, BOOL *pfRegistered) override
        {
            if (!pprekey || !tt_mem_readable(pprekey, sizeof(TF_PRESERVEDKEY_)) ||
                !pfRegistered || !tt_mem_writable(pfRegistered, sizeof(BOOL)))
                return E_INVALIDARG;
            GUID g;
            if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
            TF_PRESERVEDKEY_ pk = *pprekey;
            BOOL reg = FALSE;
            pthread_mutex_lock(&o_->lock_);
            for (const auto &k : o_->preserved_keys_) {
                if (k.guid == g && k.key.uVKey == pk.uVKey && k.key.uModifiers == pk.uModifiers) {
                    reg = TRUE;
                    break;
                }
            }
            pthread_mutex_unlock(&o_->lock_);
            *pfRegistered = reg;
            return reg ? S_OK : S_FALSE;
        }
        HRESULT WINAPI PreserveKey(TfClientId tid, const GUID &rguid, const TF_PRESERVEDKEY_ *prekey,
                                   const WCHAR *pchDesc, ULONG cchDesc) override
        {
            if (tid == 0 || !prekey || !tt_mem_readable(prekey, sizeof(TF_PRESERVEDKEY_))) return E_INVALIDARG;
            GUID g;
            if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
            TF_PRESERVEDKEY_ pk = *prekey;
            std::u16string desc;
            if (cchDesc > 0) {
                HRESULT chr = ctf_copy_guest_wstr_n(pchDesc, (size_t)cchDesc, desc);
                if (chr < 0) return chr;
            }
            pthread_mutex_lock(&o_->lock_);
            for (const auto &k : o_->preserved_keys_) {
                if (k.guid == g && k.key.uVKey == pk.uVKey && k.key.uModifiers == pk.uModifiers) {
                    pthread_mutex_unlock(&o_->lock_);
                    return TF_E_ALREADY_EXISTS_;
                }
            }
            if (!tt::try_vec_grow(o_->preserved_keys_, o_->preserved_keys_.size() + 1u)) {
                pthread_mutex_unlock(&o_->lock_);
                return E_OUTOFMEMORY;
            }
            o_->preserved_keys_.push_back({ tid, g, pk, std::move(desc) });
            pthread_mutex_unlock(&o_->lock_);
            return S_OK;
        }
        HRESULT WINAPI UnpreserveKey(const GUID &rguid, const TF_PRESERVEDKEY_ *pprekey) override
        {
            if (!pprekey || !tt_mem_readable(pprekey, sizeof(TF_PRESERVEDKEY_))) return E_INVALIDARG;
            GUID g;
            if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
            TF_PRESERVEDKEY_ pk = *pprekey;
            pthread_mutex_lock(&o_->lock_);
            for (auto it = o_->preserved_keys_.begin(); it != o_->preserved_keys_.end(); ++it) {
                if (it->guid == g && it->key.uVKey == pk.uVKey && it->key.uModifiers == pk.uModifiers) {
                    o_->preserved_keys_.erase(it);
                    pthread_mutex_unlock(&o_->lock_);
                    return S_OK;
                }
            }
            pthread_mutex_unlock(&o_->lock_);
            return CONNECT_E_NOCONNECTION_;
        }
        HRESULT WINAPI SetPreservedKeyDescription(const GUID &rguid, const WCHAR *pchDesc, ULONG cchDesc) override
        {
            GUID g;
            if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
            std::u16string desc;
            if (cchDesc > 0) {
                HRESULT chr = ctf_copy_guest_wstr_n(pchDesc, (size_t)cchDesc, desc);
                if (chr < 0) return chr;
            }
            pthread_mutex_lock(&o_->lock_);
            for (auto &k : o_->preserved_keys_) {
                if (k.guid == g) {
                    k.desc = std::move(desc);
                    pthread_mutex_unlock(&o_->lock_);
                    return S_OK;
                }
            }
            pthread_mutex_unlock(&o_->lock_);
            return E_FAIL;
        }
        HRESULT WINAPI GetPreservedKeyDescription(const GUID &rguid, BSTR *pbstrDesc) override
        {
            if (!pbstrDesc || !tt_mem_writable(pbstrDesc, sizeof(BSTR))) return E_INVALIDARG;
            *pbstrDesc = nullptr;
            GUID g;
            if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
            std::u16string desc;
            bool found = false;
            pthread_mutex_lock(&o_->lock_);
            for (const auto &k : o_->preserved_keys_) {
                if (k.guid == g) { desc = k.desc; found = true; break; }
            }
            pthread_mutex_unlock(&o_->lock_);
            if (!found) return E_FAIL;
            *pbstrDesc = tt_alloc_bstr(desc);
            return *pbstrDesc ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI SimulatePreservedKey(ITfContext_ *pic, const GUID &rguid, BOOL *pfEaten) override
        {
            if (!pfEaten || !tt_mem_writable(pfEaten, sizeof(BOOL))) return E_INVALIDARG;
            *pfEaten = FALSE;
            GUID g;
            if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
            ComBox<ITfKeyEventSink_> sink;
            pthread_mutex_lock(&o_->lock_);
            for (const auto &k : o_->preserved_keys_) {
                if (k.guid == g) {
                    for (const auto &s : o_->key_sinks_) {
                        if (s.tid == k.tid && s.sink) {
                            sink = s.sink;
                            break;
                        }
                    }
                    break;
                }
            }
            pthread_mutex_unlock(&o_->lock_);
            if (!sink || !tt_probe_com_iface(sink.get(), 9, true)) return S_OK;
            ITfKeyEventSink_ *ptr = sink.get();
            auto *h = sink.detach();
            tt::UnwindUndo sink_guard(h, unref_com_holder<ITfKeyEventSink_>);
            HRESULT hr;
            {
                tt::AppCall app;
                hr = ptr->OnPreservedKey(pic, g, pfEaten);
            }
            sink_guard.end();
            unref_com_holder<ITfKeyEventSink_>(h);
            return hr;
        }
    } keystroke_tearoff_;

    class MessagePumpTearOff final : public ITfMessagePump_ {
        ThreadMgrImpl *o_;
    public:
        explicit MessagePumpTearOff(ThreadMgrImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI PeekMessageA(MSG_ *pMsg, HWND hwnd, UINT minM, UINT maxM, UINT removeM, BOOL *pfResult) override
        {
            if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_INVALIDARG;
            auto fn = (BOOL (WINAPI *)(MSG_ *, HWND, UINT, UINT, UINT))MSCTF_CACHED_BUILTIN("user32", "PeekMessageA");
            *pfResult = fn ? fn(pMsg, hwnd, minM, maxM, removeM) : FALSE;
            return S_OK;
        }
        HRESULT WINAPI GetMessageA(MSG_ *pMsg, HWND hwnd, UINT minM, UINT maxM, BOOL *pfResult) override
        {
            if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_INVALIDARG;
            auto fn = (BOOL (WINAPI *)(MSG_ *, HWND, UINT, UINT))MSCTF_CACHED_BUILTIN("user32", "GetMessageA");
            *pfResult = fn ? fn(pMsg, hwnd, minM, maxM) : FALSE;
            return S_OK;
        }
        HRESULT WINAPI PeekMessageW(MSG_ *pMsg, HWND hwnd, UINT minM, UINT maxM, UINT removeM, BOOL *pfResult) override
        {
            if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_INVALIDARG;
            auto fn = (BOOL (WINAPI *)(MSG_ *, HWND, UINT, UINT, UINT))MSCTF_CACHED_BUILTIN("user32", "PeekMessageW");
            *pfResult = fn ? fn(pMsg, hwnd, minM, maxM, removeM) : FALSE;
            return S_OK;
        }
        HRESULT WINAPI GetMessageW(MSG_ *pMsg, HWND hwnd, UINT minM, UINT maxM, BOOL *pfResult) override
        {
            if (!pfResult || !tt_mem_writable(pfResult, sizeof(BOOL))) return E_INVALIDARG;
            auto fn = (BOOL (WINAPI *)(MSG_ *, HWND, UINT, UINT))MSCTF_CACHED_BUILTIN("user32", "GetMessageW");
            *pfResult = fn ? fn(pMsg, hwnd, minM, maxM) : FALSE;
            return S_OK;
        }
    } msgpump_tearoff_;

    class ClientIdTearOff final : public ITfClientId_ {
        ThreadMgrImpl *o_;
    public:
        explicit ClientIdTearOff(ThreadMgrImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClientId(const GUID &rclsid, TfClientId *ptid) override;
    } clientid_tearoff_;

    class UIElementMgrTearOff final : public ITfUIElementMgr_ {
        ThreadMgrImpl *o_;
    public:
        explicit UIElementMgrTearOff(ThreadMgrImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI BeginUIElement(ITfUIElement_ *element, BOOL *show, DWORD *id) override
        {
            (void)element;
            if (!show || !tt_mem_writable(show, sizeof(BOOL)) || !id || !tt_mem_writable(id, sizeof(DWORD)))
                return E_INVALIDARG;
            *show = TRUE;
            *id = 1;
            return S_OK;
        }
        HRESULT WINAPI UpdateUIElement(DWORD id) override { (void)id; return S_OK; }
        HRESULT WINAPI EndUIElement(DWORD id) override { (void)id; return S_OK; }
        HRESULT WINAPI GetUIElement(DWORD id, ITfUIElement_ **element) override
        {
            (void)id;
            if (!element || !tt_mem_writable(element, sizeof(void *))) return E_INVALIDARG;
            *element = nullptr;
            return E_INVALIDARG;
        }
        HRESULT WINAPI EnumUIElements(IEnumTfUIElements_ **enum_elements) override
        {
            if (!enum_elements || !tt_mem_writable(enum_elements, sizeof(void *))) return E_INVALIDARG;
            auto *e = new (std::nothrow) TfObjEnum<IEnumTfUIElements_, ITfUIElement_, &IID_IEnumTfUIElements_>({});
            if (!e) { *enum_elements = nullptr; return E_OUTOFMEMORY; }
            *enum_elements = e;
            return S_OK;
        }
    } uielem_tearoff_;

public:
    ThreadMgrImpl *retired_next_ = nullptr;

    explicit ThreadMgrImpl(DWORD tid)
        : thread_id_(tid),
          comp_mgr_(new (std::nothrow) CompartmentMgrImpl(false)),
          source_tearoff_(this, &sinks_),
          comp_tearoff_(this, comp_mgr_),
          source_single_tearoff_(this),
          keystroke_tearoff_(this),
          msgpump_tearoff_(this),
          clientid_tearoff_(this),
          uielem_tearoff_(this)
    {
        obj_inc();
    }

    ~ThreadMgrImpl();
    [[gnu::noinline, gnu::cold]] static void destroy(void *p);

    struct DetachedState {
        ComBox<ITfDocumentMgr_> old_focus;
        std::vector<KeyEventSinkEntry> old_ksinks;
        std::vector<std::pair<std::pair<TfClientId, GUID>, IUnknown *>> old_ssinks;
        std::unordered_map<HWND, std::pair<ITfDocumentMgr_ *, ComBox<ITfDocumentMgr_>>> old_hwnd_map;
        std::vector<std::pair<GUID, ComBox<ITfTextInputProcessor_>>> old_tips;
        HANDLE old_hook = nullptr;
        ~DetachedState()
        {
            if (tt_unwind_ending) {
                (void)old_focus.detach();
                for (auto &e : old_ksinks) (void)e.sink.detach();
                for (auto &e : old_hwnd_map) (void)e.second.second.detach();
                for (auto &e : old_tips) (void)e.second.detach();
            }
        }
        static void drain(DetachedState *s)
        {
            if (!s) return;
            if (HANDLE h = s->old_hook) {
                s->old_hook = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                typedef BOOL (WINAPI *uh_t)(HANDLE);
                if (auto uh = (uh_t)MSCTF_CACHED_BUILTIN("user32", "UnhookWindowsHookEx")) uh(h);
            }
            while (!s->old_tips.empty()) {
                auto *n = s->old_tips.back().second.detach();
                s->old_tips.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            if (auto *n = s->old_focus.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            while (!s->old_hwnd_map.empty()) {
                auto it = s->old_hwnd_map.begin();
                auto *n = it->second.second.detach();
                s->old_hwnd_map.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            while (!s->old_ksinks.empty()) {
                auto *n = s->old_ksinks.back().sink.detach();
                s->old_ksinks.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            while (!s->old_ssinks.empty()) {
                IUnknown *u = s->old_ssinks.back().second;
                s->old_ssinks.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (u) com_safe_release(u);
            }
        }
    };

    void detach_thread_state()
    {
        tt::Box<DetachedState, DetachedState::drain> st;
        if (!st) {
            if (tt_unwind_ending) return;
            DetachedState fallback;
            pthread_mutex_lock(&lock_);
            fallback.old_focus.swap(focus_);
            fallback.old_ksinks.swap(key_sinks_);
            fallback.old_tips.swap(active_tips_);
            fallback.old_hook = cbt_hook_;
            cbt_hook_ = nullptr;
            fg_key_tid_ = 0;
            fallback.old_ssinks.swap(single_sinks_);
            pthread_mutex_unlock(&lock_);
            pthread_mutex_lock(&g_dm_ctx_lock);
            fallback.old_hwnd_map.swap(hwnd_focus_);
            pthread_mutex_unlock(&g_dm_ctx_lock);
            DetachedState::drain(&fallback);
            return;
        }
        pthread_mutex_lock(&lock_);
        st->old_focus.swap(focus_);
        st->old_ksinks.swap(key_sinks_);
        st->old_tips.swap(active_tips_);
        st->old_hook = cbt_hook_;
        cbt_hook_ = nullptr;
        fg_key_tid_ = 0;
        st->old_ssinks.swap(single_sinks_);
        pthread_mutex_unlock(&lock_);

        pthread_mutex_lock(&g_dm_ctx_lock);
        st->old_hwnd_map.swap(hwnd_focus_);
        pthread_mutex_unlock(&g_dm_ctx_lock);
    }

    void ensure_cbt_hook()
    {
        pthread_mutex_lock(&lock_);
        bool have = (cbt_hook_ != nullptr);
        DWORD tid = thread_id_;
        pthread_mutex_unlock(&lock_);
        if (have) return;
        typedef HANDLE (WINAPI *swh_t)(int, LRESULT (WINAPI *)(int, WPARAM, LPARAM), HINSTANCE, DWORD);
        auto swh = (swh_t)MSCTF_CACHED_BUILTIN("user32", "SetWindowsHookExW");
        if (!swh) return;
        HANDLE h = swh(5 /* WH_CBT */, msctf_cbt_hook, nullptr, tid);
        if (!h) return;
        pthread_mutex_lock(&lock_);
        if (!cbt_hook_) { cbt_hook_ = h; h = nullptr; }
        pthread_mutex_unlock(&lock_);
        if (h) {
            typedef BOOL (WINAPI *uh_t)(HANDLE);
            if (auto uh = (uh_t)MSCTF_CACHED_BUILTIN("user32", "UnhookWindowsHookEx")) uh(h);
        }
    }

    bool lookup_hwnd_focus(HWND h, ITfDocumentMgr_ **out_dm)
    {
        *out_dm = nullptr;
        bool found = false;
        ITfDocumentMgr_ *owned = nullptr;
        ComBox<ITfDocumentMgr_> ext;
        pthread_mutex_lock(&g_dm_ctx_lock);
        auto it = hwnd_focus_.find(h);
        if (it != hwnd_focus_.end()) {
            found = true;
            if (it->second.second) {
                ext = it->second.second;
            } else if (it->second.first) {
                auto *dm = static_cast<DocumentMgrImpl *>(it->second.first);
                if (dm->try_addref()) owned = it->second.first;
            }
        }
        pthread_mutex_unlock(&g_dm_ctx_lock);
        if (ext) {
            com_safe_addref(ext.get());
            *out_dm = ext.get();
        } else {
            *out_dm = owned;
        }
        return found;
    }

    ITfDocumentMgr_ *current_focus_raw()
    {
        pthread_mutex_lock(&lock_);
        ITfDocumentMgr_ *p = focus_ ? focus_.get() : nullptr;
        pthread_mutex_unlock(&lock_);
        return p;
    }

    bool has_any_hwnd_focus()
    {
        pthread_mutex_lock(&g_dm_ctx_lock);
        bool any = !hwnd_focus_.empty();
        pthread_mutex_unlock(&g_dm_ctx_lock);
        return any;
    }

    DocumentMgrImpl *find_owned_dm(ITfDocumentMgr_ *pdim)
    {
        if (!pdim) return nullptr;
        DocumentMgrImpl *found = nullptr;
        pthread_mutex_lock(&g_dm_ctx_lock);
        for (DocumentMgrImpl *d : docs_) {
            if (static_cast<ITfDocumentMgr_ *>(d) == pdim && d->try_addref()) {
                found = d;
                break;
            }
        }
        pthread_mutex_unlock(&g_dm_ctx_lock);
        return found;
    }

    ContextImpl *get_focus_ctx_impl(HWND h)
    {
        ComBox<ITfDocumentMgr_> f;
        pthread_mutex_lock(&lock_);
        f = focus_;
        pthread_mutex_unlock(&lock_);
        ITfDocumentMgr_ *raw = f ? f.get() : nullptr;
        ITfDocumentMgr_ *looked = nullptr;
        if (!raw && h) {
            lookup_hwnd_focus(h, &looked);
            raw = looked;
        }
        ContextImpl *ctx = nullptr;
        if (DocumentMgrImpl *dm = find_owned_dm(raw)) {
            ctx = dm->get_top_ctx_impl();
            dm->Release();
        }
        if (looked) com_safe_release(looked);
        return ctx;
    }

    void cancel_dm_wayland_comp(ITfDocumentMgr_ *pdim)
    {
        if (DocumentMgrImpl *dm = find_owned_dm(pdim)) {
            ContextImpl *ctx = dm->get_top_ctx_impl();
            dm->Release();
            if (ctx) {
                tt::UnwindUndo cg(ctx, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
                ctx->cancel_wayland_composition();
                cg.end();
                ctx->Release();
            }
        }
    }

    static void sync_imm_for_current_focus()
    {
        typedef HWND (WINAPI *gf_t)(void);
        auto gf = (gf_t)MSCTF_CACHED_BUILTIN("user32", "GetFocus");
        if (gf) {
            if (HWND fh = gf()) tt_imm_sync_text_input(fh);
        }
    }

    bool has_active_tip(const GUID &clsid)
    {
        pthread_mutex_lock(&lock_);
        bool found = false;
        for (const auto &p : active_tips_) if (p.first == clsid) { found = true; break; }
        pthread_mutex_unlock(&lock_);
        return found;
    }

    void add_active_tip(const GUID &clsid, ComBox<ITfTextInputProcessor_> tip)
    {
        pthread_mutex_lock(&lock_);
        if (tt::try_vec_grow(active_tips_, active_tips_.size() + 1u))
            active_tips_.push_back({ clsid, std::move(tip) });
        pthread_mutex_unlock(&lock_);
    }
    void release_active_tip(const GUID &clsid)
    {
        tt::SelfPin<ThreadMgrImpl> self_pin(this);
        std::vector<ComBox<ITfTextInputProcessor_>> drop;
        pthread_mutex_lock(&lock_);
        size_t cnt = 0;
        for (const auto &e : active_tips_) if (e.first == clsid) cnt++;
        if (cnt && tt::try_vec_grow(drop, cnt)) {
            for (auto it = active_tips_.begin(); it != active_tips_.end(); ) {
                if (it->first == clsid) {
                    drop.push_back(std::move(it->second));
                    it = active_tips_.erase(it);
                } else {
                    ++it;
                }
            }
        }
        pthread_mutex_unlock(&lock_);
        if (drop.empty()) return;
        auto *drop_vec = new (std::nothrow) std::vector<ComBox<ITfTextInputProcessor_>>(std::move(drop));
        if (!drop_vec) return;
        tt::UnwindUndo drop_guard(drop_vec, drain_combox_vec<ITfTextInputProcessor_>);
        for (auto &tip : *drop_vec) {
            if (tip && tt_probe_com_iface(tip.get(), 5, true)) {
                tt::AppCall app;
                tip->Deactivate();
            }
        }
        drain_combox_vec_elems(*drop_vec);
        drop_guard.end();
        delete drop_vec;
    }
    bool is_activated()
    {
        pthread_mutex_lock(&lock_);
        bool act = (activate_count_ > 0);
        pthread_mutex_unlock(&lock_);
        return act;
    }

    void notify_profile_activated(DWORD prof_type, LANGID langid, const GUID &clsid,
                                  const GUID &catid, const GUID &guidProfile, HKL_ hkl, DWORD flags)
    {
        notify_sinks_guarded(sinks_, IID_ITfInputProcessorProfileActivationSink_, 4, [&](IUnknown *u) {
            ((ITfInputProcessorProfileActivationSink_ *)u)->OnActivated(
                prof_type, langid, clsid, catid, guidProfile, hkl, flags);
        });
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    DWORD get_active_flags_snapshot()
    {
        pthread_mutex_lock(&lock_);
        DWORD f = activate_count_ > 0 ? active_flags_ : 0;
        pthread_mutex_unlock(&lock_);
        return f;
    }

    void add_doc_locked(DocumentMgrImpl *dm)
    {
        if (tt::try_vec_grow(docs_, docs_.size() + 1u))
            docs_.push_back(dm);
    }
    void remove_doc_locked(DocumentMgrImpl *dm)
    {
        docs_.erase(std::remove(docs_.begin(), docs_.end(), dm), docs_.end());
        ITfDocumentMgr_ *iface = static_cast<ITfDocumentMgr_ *>(dm);
        for (auto it = hwnd_focus_.begin(); it != hwnd_focus_.end(); ) {
            if (it->second.first == iface) it = hwnd_focus_.erase(it);
            else ++it;
        }
    }

    ComBox<ITfDocumentMgr_> erase_hwnd_focus(HWND h)
    {
        ComBox<ITfDocumentMgr_> ext;
        pthread_mutex_lock(&g_dm_ctx_lock);
        auto it = hwnd_focus_.find(h);
        if (it != hwnd_focus_.end()) {
            ext = std::move(it->second.second);
            hwnd_focus_.erase(it);
        }
        pthread_mutex_unlock(&g_dm_ctx_lock);
        return ext;
    }

    void notify_init_dm(ITfDocumentMgr_ *dm)
    {
        notify_sinks_guarded(sinks_, IID_ITfThreadMgrEventSink_, 8, [dm](IUnknown *u) {
            ((ITfThreadMgrEventSink_ *)u)->OnInitDocumentMgr(dm);
        });
    }
    void notify_uninit_dm(ITfDocumentMgr_ *dm)
    {
        notify_sinks_guarded(sinks_, IID_ITfThreadMgrEventSink_, 8, [dm](IUnknown *u) {
            ((ITfThreadMgrEventSink_ *)u)->OnUninitDocumentMgr(dm);
        });
    }
    void notify_push_ctx(ITfContext_ *ctx)
    {
        notify_sinks_guarded(sinks_, IID_ITfThreadMgrEventSink_, 8, [ctx](IUnknown *u) {
            ((ITfThreadMgrEventSink_ *)u)->OnPushContext(ctx);
        });
    }
    void notify_pop_ctx(ITfContext_ *ctx)
    {
        notify_sinks_guarded(sinks_, IID_ITfThreadMgrEventSink_, 8, [ctx](IUnknown *u) {
            ((ITfThreadMgrEventSink_ *)u)->OnPopContext(ctx);
        });
    }
    void notify_set_focus(ITfDocumentMgr_ *new_f, ITfDocumentMgr_ *prev_f)
    {
        notify_sinks_guarded(sinks_, IID_ITfThreadMgrEventSink_, 8, [new_f, prev_f](IUnknown *u) {
            ((ITfThreadMgrEventSink_ *)u)->OnSetFocus(new_f, prev_f);
        });
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_ITfThreadMgr_ || g == IID_ITfThreadMgrEx_) iface = static_cast<ITfThreadMgrEx_ *>(this);
        else if (g == IID_ITfSource_) iface = static_cast<ITfSource_ *>(&source_tearoff_);
        else if (g == IID_ITfSourceSingle_) iface = static_cast<ITfSourceSingle_ *>(&source_single_tearoff_);
        else if (g == IID_ITfKeystrokeMgr_) iface = static_cast<ITfKeystrokeMgr_ *>(&keystroke_tearoff_);
        else if (g == IID_ITfCompartmentMgr_ && comp_mgr_) iface = static_cast<ITfCompartmentMgr_ *>(&comp_tearoff_);
        else if (g == IID_ITfMessagePump_) iface = static_cast<ITfMessagePump_ *>(&msgpump_tearoff_);
        else if (g == IID_ITfClientId_) iface = static_cast<ITfClientId_ *>(&clientid_tearoff_);
        else if (g == IID_ITfUIElementMgr_) iface = static_cast<ITfUIElementMgr_ *>(&uielem_tearoff_);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<ITfThreadMgrEx_ *>(this));
    }

    ULONG WINAPI AddRef() override
    {
        return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    }

    ULONG WINAPI Release() override;

    HRESULT WINAPI Activate(TfClientId *ptid) override { return ActivateEx(ptid, 0); }

    HRESULT WINAPI Deactivate() override
    {
        tt::SelfPin<ThreadMgrImpl> self_pin(this);
        bool deactivated = false;
        std::vector<std::pair<GUID, ComBox<ITfTextInputProcessor_>>> tips;
        ComBox<ITfDocumentMgr_> prev_focus;
        pthread_mutex_lock(&lock_);
        if (activate_count_ <= 0) {
            pthread_mutex_unlock(&lock_);
            return E_UNEXPECTED_;
        }
        activate_count_--;
        if (activate_count_ == 0) {
            active_flags_ = 0;
            deactivated = true;
            tips.swap(active_tips_);
            prev_focus = std::move(focus_);
        }
        pthread_mutex_unlock(&lock_);
        if (deactivated) {
            auto *pf_h = prev_focus.detach();
            auto *tip_vec = new (std::nothrow) std::vector<std::pair<GUID, ComBox<ITfTextInputProcessor_>>>(std::move(tips));
            tt::UnwindUndo pf_guard(pf_h, unref_com_holder<ITfDocumentMgr_>);
            {
                tt::UnwindUndo tips_guard(tip_vec, drain_pair_combox_vec<GUID, ITfTextInputProcessor_>);
                if (pf_h) {
                    cancel_dm_wayland_comp(pf_h->ptr);
                    notify_set_focus(nullptr, pf_h->ptr);
                }
                if (tip_vec) {
                    for (auto &p : *tip_vec) {
                        if (p.second && tt_probe_com_iface(p.second.get(), 5, true)) {
                            tt::AppCall app;
                            p.second->Deactivate();
                        }
                    }
                    drain_pair_combox_vec_elems(*tip_vec);
                }
                tips_guard.end();
            }
            delete tip_vec;
            pf_guard.end();
            unref_com_holder<ITfDocumentMgr_>(pf_h);
            sync_imm_for_current_focus();
        }
        return S_OK;
    }

    HRESULT WINAPI CreateDocumentMgr(ITfDocumentMgr_ **ppdim) override;
    HRESULT WINAPI EnumDocumentMgrs(IEnumTfDocumentMgrs_ **ppEnum) override;

    HRESULT WINAPI GetFocus(ITfDocumentMgr_ **ppdimFocus) override
    {
        if (!ppdimFocus || !tt_mem_writable(ppdimFocus, sizeof(void *))) return E_INVALIDARG;
        *ppdimFocus = nullptr;
        tt::CallRefs out_ref;
        ITfDocumentMgr_ *p = nullptr;
        {
            tt::SelfPin<ThreadMgrImpl> self_pin(this);
            msctf_drain_retired_tms();
            tt::ComBoxNode<ITfDocumentMgr_> *node = nullptr;
            {
                tt::ScopedLock lk(lock_);
                node = focus_.node();
                if (node) node->pin();
            }
            if (!node) return S_FALSE;
            tt::ComBoxPin<ITfDocumentMgr_> pin(node);
            p = pin.get();
            if (!p || !tt::com_addref_safe(p)) return E_FAIL;
            out_ref.hold(p, [](void *x) { com_safe_release(static_cast<ITfDocumentMgr_ *>(x)); });
        }
        if (!ctf_poke(ppdimFocus, p)) return E_POINTER;
        out_ref.give(p);
        return S_OK;
    }

    HRESULT WINAPI SetFocus(ITfDocumentMgr_ *pdimFocus) override
    {
        if (pdimFocus && !tt_probe_com_iface(pdimFocus, 3, true)) return E_INVALIDARG;
        tt::SelfPin<ThreadMgrImpl> self_pin(this);
        msctf_drain_retired_tms();
        ComBox<ITfDocumentMgr_> next = retain_com(pdimFocus);
        if (pdimFocus && !next) return E_OUTOFMEMORY;
        ComBox<ITfDocumentMgr_> prev;
        pthread_mutex_lock(&lock_);
        prev = std::move(focus_);
        focus_ = next;
        pthread_mutex_unlock(&lock_);

        auto *nh = next.detach();
        auto *ph = prev.detach();
        {
            tt::UnwindUndo n_guard(nh, unref_com_holder<ITfDocumentMgr_>);
            {
                tt::UnwindUndo p_guard(ph, unref_com_holder<ITfDocumentMgr_>);
                if (ph && (!nh || ph->ptr != nh->ptr)) cancel_dm_wayland_comp(ph->ptr);
                notify_set_focus(nh ? nh->ptr : nullptr, ph ? ph->ptr : nullptr);
                p_guard.end();
            }
            unref_com_holder<ITfDocumentMgr_>(ph);
            n_guard.end();
        }
        unref_com_holder<ITfDocumentMgr_>(nh);
        sync_imm_for_current_focus();
        return S_OK;
    }

    HRESULT WINAPI AssociateFocus(HWND hwnd, ITfDocumentMgr_ *pdimNew, ITfDocumentMgr_ **ppdimPrev) override
    {
        if (!ppdimPrev || !tt_mem_writable(ppdimPrev, sizeof(void *))) return E_INVALIDARG;
        *ppdimPrev = nullptr;
        if (pdimNew && !tt_probe_com_iface(pdimNew, 3, true)) return E_INVALIDARG;
        tt::SelfPin<ThreadMgrImpl> self_pin(this);
        ComBox<ITfDocumentMgr_> new_box = retain_com(pdimNew);
        if (pdimNew && !new_box) return E_OUTOFMEMORY;

        ITfDocumentMgr_ *prev_owned = nullptr;
        ComBox<ITfDocumentMgr_> prev_ext;
        pthread_mutex_lock(&g_dm_ctx_lock);
        bool new_is_own = false;
        if (pdimNew) {
            for (DocumentMgrImpl *d : docs_) {
                if (static_cast<ITfDocumentMgr_ *>(d) == pdimNew) { new_is_own = true; break; }
            }
        }
        auto it = hwnd_focus_.find(hwnd);
        if (it != hwnd_focus_.end()) {
            if (it->second.second) {
                prev_ext = std::move(it->second.second);
            } else if (it->second.first) {
                auto *dm = static_cast<DocumentMgrImpl *>(it->second.first);
                if (dm->try_addref()) prev_owned = it->second.first;
            }
            if (pdimNew) it->second = { pdimNew, new_is_own ? ComBox<ITfDocumentMgr_>{} : std::move(new_box) };
            else hwnd_focus_.erase(it);
        } else if (pdimNew) {
            if (!tt::try_hash_insert_probe(hwnd_focus_)) {
                pthread_mutex_unlock(&g_dm_ctx_lock);
                new_box.reset();
                return E_OUTOFMEMORY;
            }
            hwnd_focus_[hwnd] = { pdimNew, new_is_own ? ComBox<ITfDocumentMgr_>{} : std::move(new_box) };
        }
        pthread_mutex_unlock(&g_dm_ctx_lock);
        new_box.reset(); /* drop extra ref if owned */
        if (prev_ext) {
            ITfDocumentMgr_ *p = prev_ext.get();
            com_safe_addref(p);
            prev_ext.reset();
            if (!ctf_poke(ppdimPrev, p)) { com_safe_release(p); return E_POINTER; }
        } else if (prev_owned) {
            if (!ctf_poke(ppdimPrev, prev_owned)) { prev_owned->Release(); return E_POINTER; }
        }
        ensure_cbt_hook();
        if (hwnd) {
            typedef HWND (WINAPI *gf_t)(void);
            auto gf = (gf_t)MSCTF_CACHED_BUILTIN("user32", "GetFocus");
            if (gf && gf() == hwnd) {
                if (current_focus_raw() != pdimNew) SetFocus(pdimNew);
                else tt_imm_sync_text_input(hwnd);
            }
        }
        return S_OK;
    }

    HRESULT WINAPI IsThreadFocus(BOOL *pfThreadFocus) override
    {
        if (!pfThreadFocus || !tt_mem_writable(pfThreadFocus, sizeof(BOOL))) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        BOOL res = (focus_ != nullptr) ? TRUE : FALSE;
        pthread_mutex_unlock(&lock_);
        *pfThreadFocus = res;
        return S_OK;
    }

    HRESULT WINAPI GetFunctionProvider(const GUID &clsid, ITfFunctionProvider_ **ppFuncProv) override
    {
        if (!ppFuncProv || !tt_mem_writable(ppFuncProv, sizeof(void *))) return E_INVALIDARG;
        *ppFuncProv = nullptr;
        GUID g{};
        if (!SinkTable::read_refguid(clsid, &g)) return E_INVALIDARG;
        if (g == GUID_SYSTEM_FUNCTIONPROVIDER_) {
            auto *fp = new (std::nothrow) SystemFunctionProviderImpl();
            if (!fp) return E_OUTOFMEMORY;
            *ppFuncProv = fp;
            return S_OK;
        }
        return TF_E_NOPROVIDER_;
    }

    HRESULT WINAPI EnumFunctionProviders(IEnumTfFunctionProviders_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        auto *e = new (std::nothrow) TfObjEnum<IEnumTfFunctionProviders_, ITfFunctionProvider_, &IID_IEnumTfFunctionProviders_>({});
        if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }

    HRESULT WINAPI GetGlobalCompartment(ITfCompartmentMgr_ **ppCompMgr) override
    {
        if (!ppCompMgr || !tt_mem_writable(ppCompMgr, sizeof(void *))) return E_INVALIDARG;
        CompartmentMgrImpl *m = get_global_comp_mgr();
        if (!m) { *ppCompMgr = nullptr; return E_OUTOFMEMORY; }
        *ppCompMgr = m;
        return S_OK;
    }

    HRESULT WINAPI ActivateEx(TfClientId *id, DWORD flags) override
    {
        if (!id || !tt_mem_writable(id, sizeof(TfClientId))) return E_INVALIDARG;
        bool first = false;
        pthread_mutex_lock(&lock_);
        if (activate_count_ == 0) {
            if (!client_id_) {
                GUID g{};
                typedef HRESULT (WINAPI *ccg_t)(GUID *);
                auto ccg = (ccg_t)MSCTF_CACHED_BUILTIN("ole32", "CoCreateGuid");
                if (!ccg || ccg(&g) != S_OK) {
                    static uint32_t seq = 1;
                    g.d1 = 0x54464349u;
                    g.d2 = (WORD)thread_id_;
                    g.d3 = (WORD)__atomic_fetch_add(&seq, 1, __ATOMIC_RELAXED);
                }
                pthread_mutex_unlock(&lock_);
                TfClientId cid_atom = tf_register_guid_atom(g);
                pthread_mutex_lock(&lock_);
                if (!client_id_) client_id_ = cid_atom;
            }
            active_flags_ = flags | TF_TMF_ACTIVATED_;
            first = true;
        }
        activate_count_++;
        TfClientId cid = client_id_;
        pthread_mutex_unlock(&lock_);
        *id = cid;
        if (first) activate_tips_for_thread(this);
        return S_OK;
    }

    HRESULT WINAPI GetActiveFlags(DWORD *flags) override
    {
        if (!flags || !tt_mem_writable(flags, sizeof(DWORD))) return E_INVALIDARG;
        *flags = get_active_flags_snapshot();
        return S_OK;
    }
};

static pthread_mutex_t g_tm_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, ThreadMgrImpl *> g_thread_mgrs;
static size_t g_thread_mgrs_count = 0;
static ThreadMgrImpl *g_retired_tms = nullptr;
static uint32_t g_retired_tms_pending = 0;
static pthread_once_t g_tm_tls_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_tm_tls_key;

static void msctf_repush_retired_tms(void *p)
{
    auto *cur = static_cast<ThreadMgrImpl *>(p);
    if (!cur) return;
    ThreadMgrImpl *tail = cur;
    while (tail->retired_next_) tail = tail->retired_next_;
    tt::PlainLock lk(g_tm_lock);
    tail->retired_next_ = g_retired_tms;
    g_retired_tms = cur;
    __atomic_store_n(&g_retired_tms_pending, 1u, __ATOMIC_RELEASE);
}

/* Drains ThreadMgrs retired by pthread_key dtors only on safe TEB-bearing MSCTF entry points. */
static void msctf_drain_retired_tms(void)
{
    if (__builtin_expect(__atomic_load_n(&g_retired_tms_pending, __ATOMIC_ACQUIRE) == 0, 1))
        return;
    if (tt_unwind_ending || tt_nosuspend || !tt_thread_has_teb())
        return;
    tt::UnwindUndo next_u(nullptr, msctf_repush_retired_tms, /*at_end=*/true);
    ThreadMgrImpl *cur = nullptr;
    {
        tt::ScopedLock lk(g_tm_lock);
        cur = g_retired_tms;
        g_retired_tms = nullptr;
        __atomic_store_n(&g_retired_tms_pending, 0u, __ATOMIC_RELEASE);
        next_u.held(cur);
    }
    while (cur) {
        ThreadMgrImpl *next = nullptr;
        tt::UnwindUndo cur_u(nullptr, [](void *q) {
            if (!q) return;
            auto *tm = static_cast<ThreadMgrImpl *>(q);
            if (tt_unwind_ending) { msctf_repush_retired_tms(tm); return; }
            tm->Release();
        }, /*at_end=*/true);
        {
            tt::NoStop ns;
            next = cur->retired_next_;
            cur->retired_next_ = nullptr;
            cur_u.held(cur);
            next_u.held(next);
        }
        cur->detach_thread_state();
        {
            tt::NoStop ns;
            cur_u.end();
        }
        cur->Release();
        cur = next;
    }
    next_u.end();
}

static DWORD current_tid(void);

static LRESULT WINAPI msctf_cbt_hook(int code, WPARAM wp, LPARAM lp)
{
    if (code == 9 /* HCBT_SETFOCUS */) {
        DWORD tid = current_tid();
        ThreadMgrImpl *tm = nullptr;
        {
            tt::ScopedLock lk(g_tm_lock);
            auto it = g_thread_mgrs.find(tid);
            if (it != g_thread_mgrs.end() && it->second->try_addref()) tm = it->second;
        }
        if (tm) {
            tt::UnwindUndo tm_guard(tm, [](void *p) { static_cast<ThreadMgrImpl *>(p)->Release(); });
            HWND h_gain = (HWND)wp;
            ITfDocumentMgr_ *target = nullptr;
            if (h_gain) tm->lookup_hwnd_focus(h_gain, &target);
            {
                tt::UnwindUndo tgt_guard(target, [](void *p) { com_safe_release(static_cast<ITfDocumentMgr_ *>(p)); });
                if (tm->current_focus_raw() != target) tm->SetFocus(target);
                tgt_guard.end();
            }
            com_safe_release(target);
            tm_guard.end();
            tm->Release();
        }
    }
    typedef LRESULT (WINAPI *cnh_t)(HANDLE, int, WPARAM, LPARAM);
    auto cnh = (cnh_t)MSCTF_CACHED_BUILTIN("user32", "CallNextHookEx");
    return cnh ? cnh(nullptr, code, wp, lp) : 0;
}

static void tm_thread_exit_cleanup(void *arg)
{
    DWORD tid = (DWORD)(uintptr_t)arg;
    if (!tid) return;
    /* Host-only map detach under ScopedLock (dtor may run at tt_nosuspend == 0 inside __nptl_deallocate_tsd):
     * never call UnhookWindowsHookEx or guest COM Release() here; defer to safe MSCTF entry points. */
    tt::ScopedLock lk(g_tm_lock);
    auto it = g_thread_mgrs.find(tid);
    if (it != g_thread_mgrs.end()) {
        ThreadMgrImpl *tm = it->second;
        if (tm && tm->try_addref()) {
            tm->retired_next_ = g_retired_tms;
            g_retired_tms = tm;
            __atomic_store_n(&g_retired_tms_pending, 1u, __ATOMIC_RELEASE);
        }
        g_thread_mgrs.erase(it);
        __atomic_store_n(&g_thread_mgrs_count, g_thread_mgrs.size(), __ATOMIC_RELEASE);
    }
}

static void init_tm_tls_key(void)
{
    pthread_key_create(&g_tm_tls_key, tm_thread_exit_cleanup);
}

HRESULT WINAPI ThreadMgrImpl::ClientIdTearOff::GetClientId(const GUID &rclsid, TfClientId *ptid)
{
    if (!ptid || !tt_mem_writable(ptid, sizeof(TfClientId))) return E_INVALIDARG;
    GUID g;
    if (!SinkTable::read_refguid(rclsid, &g)) return E_INVALIDARG;
    *ptid = tf_register_guid_atom(g);
    return S_OK;
}

ULONG WINAPI ThreadMgrImpl::Release()
{
    LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    if (r == 0) TT_COM_COLD({
        bool do_del = false;
        {
            tt::ScopedLock lk(g_tm_lock);
            if (__atomic_load_n(&refs_, __ATOMIC_ACQUIRE) == 0) {
                auto it = g_thread_mgrs.find(thread_id_);
                if (it != g_thread_mgrs.end() && it->second == this) {
                    g_thread_mgrs.erase(it);
                    __atomic_store_n(&g_thread_mgrs_count, g_thread_mgrs.size(), __ATOMIC_RELEASE);
                }
                do_del = true;
            }
        }
        if (do_del) destroy(this);
    });
    return (ULONG)r;
}

static DWORD current_tid(void)
{
    return tt_thread_has_teb() ? tt_win_id(tt_current()->tid) : 1;
}

static HRESULT get_or_create_thread_mgr(bool create, const GUID &iid, void **out)
{
    msctf_drain_retired_tms();
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_INVALIDARG;
    *out = nullptr;
    DWORD tid = current_tid();

    ThreadMgrImpl *tm = nullptr;
    ThreadMgrImpl *oom_tm = nullptr;
    bool created = false;
    {
        tt::ScopedLock lk(g_tm_lock);
        auto it = g_thread_mgrs.find(tid);
        if (it != g_thread_mgrs.end() && it->second->try_addref()) {
            tm = it->second;
        } else if (create) {
            ThreadMgrImpl *cand = new (std::nothrow) ThreadMgrImpl(tid);
            if (!cand) return E_OUTOFMEMORY;
            if (!tt::try_hash_insert_probe(g_thread_mgrs)) {
                oom_tm = cand;
            } else {
                g_thread_mgrs[tid] = cand;
                __atomic_store_n(&g_thread_mgrs_count, g_thread_mgrs.size(), __ATOMIC_RELEASE);
                tm = cand;
                created = true;
            }
        }
    }
    if (oom_tm) {
        oom_tm->Release();
        return E_OUTOFMEMORY;
    }

    if (created) {
        pthread_once(&g_tm_tls_once, init_tm_tls_key);
        pthread_setspecific(g_tm_tls_key, (void *)(uintptr_t)tid);
    }

    if (!tm) return S_OK;
    HRESULT hr = tm->QueryInterface(iid, out);
    tm->Release();
    return hr;
}

/* g_dm_ctx_lock declared above ContextImpl */

ThreadMgrImpl::~ThreadMgrImpl()
{
    (void)focus_.detach();
    for (auto &k : key_sinks_) (void)k.sink.detach();
    key_sinks_.clear();
    for (auto &t : active_tips_) (void)t.second.detach();
    active_tips_.clear();
    for (auto &kv : hwnd_focus_) (void)kv.second.second.detach();
    hwnd_focus_.clear();
    single_sinks_.clear();
    sinks_.detach_all_no_release();
    pthread_mutex_destroy(&lock_);
    obj_dec();
}

[[gnu::noinline, gnu::cold]] void ThreadMgrImpl::destroy(void *p)
{
    auto *self = static_cast<ThreadMgrImpl *>(p);
    if (!self || tt_unwind_ending) return;
    pthread_mutex_lock(&g_dm_ctx_lock);
    for (DocumentMgrImpl *dm : self->docs_) dm->clear_tm_locked();
    self->docs_.clear();
    pthread_mutex_unlock(&g_dm_ctx_lock);

    tt::UnwindUndo retry(self, destroy);
    self->detach_thread_state();
    ComBox<IUnknown> s;
    while (self->sinks_.pop_one(s)) {
        auto *sh = s.detach();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (sh) sh->release();
    }
    if (CompartmentMgrImpl *cm = self->comp_mgr_) {
        self->comp_mgr_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        cm->Release();
    }
    retry.end();
    delete self;
}

HRESULT WINAPI ThreadMgrImpl::CreateDocumentMgr(ITfDocumentMgr_ **ppdim)
{
    if (!ppdim || !tt_mem_writable(ppdim, sizeof(void *))) return E_POINTER;
    *ppdim = nullptr;
    DocumentMgrImpl *dm = new (std::nothrow) DocumentMgrImpl(this);
    if (!dm) return E_OUTOFMEMORY;
    *ppdim = dm;
    return S_OK;
}

HRESULT WINAPI ThreadMgrImpl::EnumDocumentMgrs(IEnumTfDocumentMgrs_ **ppEnum)
{
    if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
    std::vector<ITfDocumentMgr_ *> list;
    pthread_mutex_lock(&g_dm_ctx_lock);
    if (!docs_.empty() && !tt::try_vec_grow(list, docs_.size())) {
        pthread_mutex_unlock(&g_dm_ctx_lock);
        *ppEnum = nullptr;
        return E_OUTOFMEMORY;
    }
    for (DocumentMgrImpl *dm : docs_) {
        if (dm->try_addref()) list.push_back(dm);
    }
    pthread_mutex_unlock(&g_dm_ctx_lock);
    auto *e = new (std::nothrow) TfObjEnum<IEnumTfDocumentMgrs_, ITfDocumentMgr_, &IID_IEnumTfDocumentMgrs_>(list);
    for (auto *dm : list) dm->Release();
    if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
    *ppEnum = e;
    return S_OK;
}

ContextImpl::ContextImpl(TfClientId tidOwner, DocumentMgrImpl *dm,
                         ComBox<ITextStoreACP_> text_store, AcpSinkImpl *acp_sink)
    : owner_tid_(tidOwner), dm_(dm),
      text_store_(std::move(text_store)), acp_sink_(acp_sink),
      comp_mgr_(new (std::nothrow) CompartmentMgrImpl(false)),
      source_tearoff_(this, &sinks_),
      comp_tearoff_(this, comp_mgr_),
      comp_svc_tearoff_(this),
      owner_svc_tearoff_(this),
      insert_tearoff_(this)
{
    obj_inc();
    if (dm_) {
        pthread_mutex_lock(&g_dm_ctx_lock);
        dm_->register_ctx_locked(this);
        pthread_mutex_unlock(&g_dm_ctx_lock);
    }
}

/* Helper to extract ACP [start, end] from any ITfRange (fast-path or QI ITfRangeACP). */
static bool range_get_acp_bounds(ITfRange_ *r, LONG *out_start, LONG *out_end)
{
    if (!r || !tt_probe_com_iface(r, 3, true)) return false;
    void *q = nullptr;
    HRESULT qhr = ctf_qi_local(r, IID_ITfRangeACP_, &q);
    if (qhr != S_OK || !q) return false;
    auto *ra = (ITfRangeACP_ *)q;
    LONG s = 0, len = 0;
    HRESULT hr = E_FAIL;
    {
        tt::UnwindUndo ra_guard(ra, [](void *p) { com_safe_release(static_cast<ITfRangeACP_ *>(p)); });
        if (tt_probe_com_iface(ra, 26, true)) {
            tt::AppCall app;
            hr = ra->GetExtent(&s, &len);
        }
        ra_guard.end();
    }
    com_safe_release(ra);
    if (hr < 0 || s < 0 || len < 0) return false;
    LONG e = 0;
    if (__builtin_add_overflow(s, len, &e)) return false;
    *out_start = s;
    *out_end = e;
    return true;
}

class CompositionImpl final : public ITfComposition_ {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ContextImpl *ctx_; /* weak back-ptr detached by ~ContextImpl / EndComposition */
    LONG start_;
    LONG end_;
    GUID owner_clsid_;
    ComBox<ITfCompositionSink_> sink_;
    bool ended_ = false;

    class ViewTearOff final : public ITfCompositionView_ {
        CompositionImpl *o_;
    public:
        explicit ViewTearOff(CompositionImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetOwnerClsid(GUID *pclsid) override
        {
            if (!pclsid || !tt_mem_writable(pclsid, sizeof(GUID))) return E_INVALIDARG;
            pthread_mutex_lock(&o_->lock_);
            GUID g = o_->owner_clsid_;
            pthread_mutex_unlock(&o_->lock_);
            *pclsid = g;
            return S_OK;
        }
        HRESULT WINAPI GetRange(ITfRange_ **ppRange) override { return o_->GetRange(ppRange); }
    } view_tearoff_;

public:
    CompositionImpl(ContextImpl *ctx, LONG start, LONG end, const GUID &owner_clsid, ComBox<ITfCompositionSink_> sink)
        : ctx_(ctx), start_(start), end_(end), owner_clsid_(owner_clsid), sink_(std::move(sink)), view_tearoff_(this)
    {
        obj_inc();
    }
    ~CompositionImpl()
    {
        pthread_mutex_lock(&g_ctx_sub_lock);
        if (ctx_) {
            ctx_->unregister_composition_locked(this);
            ctx_ = nullptr;
        }
        pthread_mutex_unlock(&g_ctx_sub_lock);
        (void)sink_.detach();
        pthread_mutex_destroy(&lock_);
        obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CompositionImpl *>(p);
        if (!self || tt_unwind_ending) return;
        pthread_mutex_lock(&g_ctx_sub_lock);
        if (self->ctx_) {
            self->ctx_->unregister_composition_locked(self);
            self->ctx_ = nullptr;
        }
        pthread_mutex_unlock(&g_ctx_sub_lock);
        ComHolder<ITfCompositionSink_> *sh = nullptr;
        pthread_mutex_lock(&self->lock_);
        sh = self->sink_.detach();
        pthread_mutex_unlock(&self->lock_);
        if (sh) {
            tt::UnwindUndo retry(self, destroy);
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            sh->release();
            retry.end();
        }
        delete self;
    }

    ITfCompositionView_ *view_iface() { return &view_tearoff_; }

    bool is_ended()
    {
        pthread_mutex_lock(&lock_);
        bool e = ended_;
        pthread_mutex_unlock(&lock_);
        return e;
    }

    void set_range_bounds(LONG s, LONG e)
    {
        pthread_mutex_lock(&lock_);
        start_ = s;
        end_ = e >= s ? e : s;
        pthread_mutex_unlock(&lock_);
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    /* Called under g_ctx_sub_lock from ~ContextImpl: detaches ctx_ and collects sink for off-lock drop. */
    void detach_ctx_locked(std::vector<ComBox<ITfCompositionSink_>> *drop_sinks)
    {
        ctx_ = nullptr;
        pthread_mutex_lock(&lock_);
        ended_ = true;
        if (sink_ && drop_sinks && tt::try_vec_grow(*drop_sinks, drop_sinks->size() + 1u))
            drop_sinks->push_back(std::move(sink_));
        pthread_mutex_unlock(&lock_);
    }

    ContextImpl *lock_ctx()
    {
        pthread_mutex_lock(&g_ctx_sub_lock);
        ContextImpl *c = (ctx_ && ctx_->try_addref()) ? ctx_ : nullptr;
        pthread_mutex_unlock(&g_ctx_sub_lock);
        return c;
    }

    bool overlaps(LONG s, LONG e)
    {
        pthread_mutex_lock(&lock_);
        bool ok = !ended_ && !(end_ < s || e < start_);
        pthread_mutex_unlock(&lock_);
        return ok;
    }

    void swap_sink(TfEditCookie ec, ComBox<ITfCompositionSink_> new_sink)
    {
        ComBox<ITfCompositionSink_> old_sink;
        pthread_mutex_lock(&lock_);
        old_sink = std::move(sink_);
        sink_ = std::move(new_sink);
        pthread_mutex_unlock(&lock_);
        if (old_sink && tt_probe_com_iface(old_sink.get(), 4, true)) {
            auto *sh = old_sink.detach();
            tt::SelfPin<CompositionImpl> self_pin(this);
            {
                tt::UnwindUndo sink_guard(sh, unref_com_holder<ITfCompositionSink_>);
                {
                    tt::AppCall app;
                    sh->ptr->OnCompositionTerminated(ec, this);
                }
                sink_guard.end();
            }
            unref_com_holder<ITfCompositionSink_>(sh);
        }
        old_sink.reset();
    }

    void terminate_now(TfEditCookie ec)
    {
        ContextImpl *prev_ctx = nullptr;
        pthread_mutex_lock(&g_ctx_sub_lock);
        if (ctx_) {
            if (ctx_->try_addref()) prev_ctx = ctx_;
            ctx_->unregister_composition_locked(this);
            ctx_ = nullptr;
        }
        pthread_mutex_unlock(&g_ctx_sub_lock);
        ComBox<ITfCompositionSink_> old_sink;
        bool was_ended = false;
        pthread_mutex_lock(&lock_);
        was_ended = ended_;
        ended_ = true;
        old_sink = std::move(sink_);
        pthread_mutex_unlock(&lock_);
        tt::UnwindUndo ctx_guard(prev_ctx, [](void *p) { if (p) static_cast<ContextImpl *>(p)->Release(); });
        if (!was_ended) {
            if (old_sink && tt_probe_com_iface(old_sink.get(), 4, true)) {
                auto *sh = old_sink.detach();
                tt::UnwindUndo sink_guard(sh, unref_com_holder<ITfCompositionSink_>);
                {
                    tt::SelfPin<CompositionImpl> self_pin(this);
                    tt::AppCall app;
                    sh->ptr->OnCompositionTerminated(ec, this);
                }
                sink_guard.end();
                unref_com_holder<ITfCompositionSink_>(sh);
            }
            if (prev_ctx) {
                tt::SelfPin<CompositionImpl> self_pin(this);
                prev_ctx->notify_owner_end_comp(this);
            }
        }
        ctx_guard.end();
        if (prev_ctx) prev_ctx->Release();
        old_sink.reset();
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_ITfComposition_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITfComposition_ *>(this), static_cast<ITfComposition_ *>(this));
        }
        if (g == IID_ITfCompositionView_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITfCompositionView_ *>(&view_tearoff_), static_cast<ITfComposition_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetRange(ITfRange_ **ppRange) override
    {
        if (!ppRange || !tt_mem_writable(ppRange, sizeof(void *))) return E_INVALIDARG;
        *ppRange = nullptr;
        ContextImpl *c = lock_ctx();
        pthread_mutex_lock(&lock_);
        LONG s = start_, e = end_;
        pthread_mutex_unlock(&lock_);
        auto *r = new (std::nothrow) RangeImpl(c, s, e);
        if (c) c->Release();
        if (!r) return E_OUTOFMEMORY;
        *ppRange = r;
        return S_OK;
    }
    HRESULT WINAPI ShiftStart(TfEditCookie ecWrite, ITfRange_ *pNewStart) override
    {
        if (!pNewStart) return E_INVALIDARG;
        ContextImpl *c = lock_ctx();
        pthread_mutex_lock(&lock_);
        bool ended = ended_;
        pthread_mutex_unlock(&lock_);
        if (ended || !c) { if (c) c->Release(); return E_FAIL; }
        bool ok = c->is_valid_cookie(ecWrite);
        if (!ok) { c->Release(); return TF_E_NOLOCK_; }
        tt::UnwindUndo ctx_guard(c, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
        tt::SelfPin<CompositionImpl> self_pin(this);
        LONG ns = 0, ne = 0;
        if (!range_get_acp_bounds(pNewStart, &ns, &ne)) { ctx_guard.end(); c->Release(); return E_INVALIDARG; }
        LONG cur_s = 0, cur_e = 0;
        pthread_mutex_lock(&lock_);
        start_ = ns;
        if (end_ < start_) end_ = start_;
        cur_s = start_; cur_e = end_;
        pthread_mutex_unlock(&lock_);
        c->notify_owner_update_comp(this, cur_s, cur_e);
        ctx_guard.end();
        c->Release();
        return S_OK;
    }
    HRESULT WINAPI ShiftEnd(TfEditCookie ecWrite, ITfRange_ *pNewEnd) override
    {
        if (!pNewEnd) return E_INVALIDARG;
        ContextImpl *c = lock_ctx();
        pthread_mutex_lock(&lock_);
        bool ended = ended_;
        pthread_mutex_unlock(&lock_);
        if (ended || !c) { if (c) c->Release(); return E_FAIL; }
        bool ok = c->is_valid_cookie(ecWrite);
        if (!ok) { c->Release(); return TF_E_NOLOCK_; }
        tt::UnwindUndo ctx_guard(c, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
        tt::SelfPin<CompositionImpl> self_pin(this);
        LONG ns = 0, ne = 0;
        if (!range_get_acp_bounds(pNewEnd, &ns, &ne)) { ctx_guard.end(); c->Release(); return E_INVALIDARG; }
        LONG cur_s = 0, cur_e = 0;
        pthread_mutex_lock(&lock_);
        end_ = ne;
        if (start_ > end_) start_ = end_;
        cur_s = start_; cur_e = end_;
        pthread_mutex_unlock(&lock_);
        c->notify_owner_update_comp(this, cur_s, cur_e);
        ctx_guard.end();
        c->Release();
        return S_OK;
    }
    HRESULT WINAPI EndComposition(TfEditCookie ecWrite) override
    {
        ContextImpl *c = lock_ctx();
        pthread_mutex_lock(&lock_);
        bool ended = ended_;
        pthread_mutex_unlock(&lock_);
        if (ended) { if (c) c->Release(); return S_OK; }
        if (!c) return E_FAIL;
        bool ok = c->is_valid_cookie(ecWrite);
        c->Release();
        if (!ok) return TF_E_NOLOCK_;
        terminate_now(ecWrite);
        return S_OK;
    }
};

struct PropVarBox {
    LONG refs = 1;
    VARIANT v{};
    PropVarBox() { tt_VariantInit(&v); }
    PropVarBox(const PropVarBox &) = delete;
    PropVarBox &operator=(const PropVarBox &) = delete;
    ~PropVarBox() { tt_VariantClear(&v); }
};

class PropVarRef {
    PropVarBox *p_ = nullptr;
public:
    PropVarRef() = default;
    explicit PropVarRef(PropVarBox *p) : p_(p) {}
    PropVarRef(const PropVarRef &o) : p_(o.p_) { if (p_) __atomic_add_fetch(&p_->refs, 1, __ATOMIC_RELAXED); }
    PropVarRef(PropVarRef &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    PropVarRef &operator=(const PropVarRef &o)
    {
        if (this != &o) {
            if (o.p_) __atomic_add_fetch(&o.p_->refs, 1, __ATOMIC_RELAXED);
            reset();
            p_ = o.p_;
        }
        return *this;
    }
    PropVarRef &operator=(PropVarRef &&o) noexcept
    {
        if (this != &o) { reset(); p_ = o.p_; o.p_ = nullptr; }
        return *this;
    }
    ~PropVarRef() { reset(); }
    static void unref_box(void *p)
    {
        auto *b = static_cast<PropVarBox *>(p);
        if (b && __atomic_sub_fetch(&b->refs, 1, __ATOMIC_ACQ_REL) == 0) {
            VARIANT tmp = b->v;
            tt_VariantInit(&b->v);
            delete b;
            tt_VariantClear(&tmp);
        }
    }
    PropVarBox *release_box() noexcept
    {
        PropVarBox *r = p_;
        p_ = nullptr;
        return r;
    }
    void reset()
    {
        PropVarBox *old = p_;
        p_ = nullptr;
        unref_box(old);
    }
    PropVarBox *operator->() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
};

struct PropSpan {
    LONG start = 0;
    LONG end = 0;
    PropVarRef val;
    ComBox<ITfPropertyStore_> store;
};

static bool prop_spans_overlap(LONG a0, LONG a1, LONG b0, LONG b1)
{
    if (a0 == a1) return a0 >= b0 && a0 <= b1;
    if (b0 == b1) return b0 >= a0 && b0 <= a1;
    return !(a1 <= b0 || b1 <= a0);
}

class PropertyImpl final : public ITfProperty_ {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    ContextImpl *ctx_; /* weak back-ptr guarded by g_ctx_sub_lock */
    GUID guid_;
    bool read_only_;
    std::vector<PropSpan> spans_;

    ContextImpl *lock_ctx()
    {
        pthread_mutex_lock(&g_ctx_sub_lock);
        ContextImpl *c = (ctx_ && ctx_->try_addref()) ? ctx_ : nullptr;
        pthread_mutex_unlock(&g_ctx_sub_lock);
        return c;
    }

public:
    PropertyImpl(ContextImpl *ctx, const GUID &g, bool read_only)
        : ctx_(ctx), guid_(g), read_only_(read_only)
    {
        obj_inc();
    }
    ~PropertyImpl()
    {
        pthread_mutex_lock(&g_ctx_sub_lock);
        if (ctx_) {
            ctx_->unregister_property_locked(this, read_only_, guid_);
            ctx_ = nullptr;
        }
        pthread_mutex_unlock(&g_ctx_sub_lock);
        for (auto &sp : spans_) {
            (void)sp.val.release_box();
            (void)sp.store.detach();
        }
        spans_.clear();
        pthread_mutex_destroy(&lock_);
        obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<PropertyImpl *>(p);
        if (!self || tt_unwind_ending) return;
        pthread_mutex_lock(&g_ctx_sub_lock);
        if (self->ctx_) {
            self->ctx_->unregister_property_locked(self, self->read_only_, self->guid_);
            self->ctx_ = nullptr;
        }
        pthread_mutex_unlock(&g_ctx_sub_lock);
        if (!self->spans_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->spans_.empty()) {
                PropVarBox *vb = self->spans_.back().val.release_box();
                auto *sh = self->spans_.back().store.detach();
                self->spans_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (sh) {
                    tt::UnwindUndo vb_guard(vb, PropVarRef::unref_box);
                    unref_com_holder<ITfPropertyStore_>(sh);
                    vb_guard.end();
                }
                if (vb) PropVarRef::unref_box(vb);
            }
            retry.end();
        }
        delete self;
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    void detach_ctx_locked() { ctx_ = nullptr; }

    static void drain_prop_spans(std::vector<PropSpan> *drop)
    {
        if (!drop) return;
        tt::UnwindUndo drop_guard(drop, [](void *p) { drain_prop_spans(static_cast<std::vector<PropSpan> *>(p)); });
        while (!drop->empty()) {
            PropVarBox *vb = drop->back().val.release_box();
            auto *sh = drop->back().store.detach();
            drop->pop_back();
            if (sh) {
                tt::UnwindUndo vb_guard(vb, PropVarRef::unref_box);
                unref_com_holder<ITfPropertyStore_>(sh);
                vb_guard.end();
            }
            if (vb) PropVarRef::unref_box(vb);
        }
        drop_guard.end();
        delete drop;
    }

    HRESULT set_span_value_internal(LONG s, LONG e, const VARIANT *v)
    {
        tt::SelfPin<PropertyImpl> self_pin(this);
        auto *vb = new (std::nothrow) PropVarBox();
        if (!vb) return E_OUTOFMEMORY;
        if (v) {
            tt::UnwindUndo vb_guard(vb, PropVarRef::unref_box);
            HRESULT hr = tt_VariantCopy(&vb->v, v);
            vb_guard.end();
            if (hr < 0) { PropVarRef::unref_box(vb); return hr; }
        }
        auto *drop = new (std::nothrow) std::vector<PropSpan>();
        if (!drop) { PropVarRef::unref_box(vb); return E_OUTOFMEMORY; }
        PropSpan sp;
        sp.start = s; sp.end = e; sp.val = PropVarRef(vb);
        pthread_mutex_lock(&lock_);
        size_t ov = 0;
        for (const auto &cur : spans_) if (prop_spans_overlap(cur.start, cur.end, s, e)) ov++;
        if ((ov > 0 && !tt::try_vec_grow(*drop, ov)) ||
            (ov == 0 && !tt::try_vec_grow(spans_, spans_.size() + 1u))) {
            pthread_mutex_unlock(&lock_);
            delete drop;
            return E_OUTOFMEMORY;
        }
        for (auto it = spans_.begin(); it != spans_.end(); ) {
            if (prop_spans_overlap(it->start, it->end, s, e)) {
                drop->push_back(std::move(*it));
                it = spans_.erase(it);
            } else {
                ++it;
            }
        }
        spans_.push_back(std::move(sp));
        pthread_mutex_unlock(&lock_);
        drain_prop_spans(drop);
        return S_OK;
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_ITfReadOnlyProperty_ || (!read_only_ && g == IID_ITfProperty_)) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITfProperty_ *>(this), static_cast<ITfProperty_ *>(this));
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI GetType(GUID *pguid) override
    {
        if (!pguid || !tt_mem_writable(pguid, sizeof(GUID))) return E_INVALIDARG;
        *pguid = guid_;
        return S_OK;
    }
    HRESULT WINAPI EnumRanges(TfEditCookie ec, IEnumTfRanges_ **ppEnum, ITfRange_ *pTargetRange) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        *ppEnum = nullptr;
        ContextImpl *c = lock_ctx();
        if (!c) return E_FAIL;
        if (!c->is_valid_cookie(ec)) { c->Release(); return TF_E_NOLOCK_; }
        LONG ts = 0, te = 0x7FFFFFFF;
        if (pTargetRange && !range_get_acp_bounds(pTargetRange, &ts, &te)) {
            c->Release();
            return E_INVALIDARG;
        }
        std::vector<std::pair<LONG, LONG>> bounds;
        pthread_mutex_lock(&lock_);
        size_t cnt = 0;
        for (const auto &sp : spans_) if (!(sp.end < ts || te < sp.start)) cnt++;
        if (cnt && !tt::try_vec_grow(bounds, cnt)) {
            pthread_mutex_unlock(&lock_);
            c->Release();
            return E_OUTOFMEMORY;
        }
        for (const auto &sp : spans_) {
            if (!(sp.end < ts || te < sp.start))
                bounds.push_back({ sp.start, sp.end });
        }
        pthread_mutex_unlock(&lock_);
        std::vector<ITfRange_ *> ranges;
        for (auto &b : bounds) {
            auto *r = new (std::nothrow) RangeImpl(c, b.first, b.second);
            if (!r) {
                for (auto *x : ranges) x->Release();
                c->Release();
                return E_OUTOFMEMORY;
            }
            ranges.push_back(r);
        }
        c->Release();
        auto *e = new (std::nothrow) TfObjEnum<IEnumTfRanges_, ITfRange_, &IID_IEnumTfRanges_>(ranges);
        for (auto *x : ranges) x->Release();
        if (!e) return E_OUTOFMEMORY;
        *ppEnum = e;
        return S_OK;
    }
    HRESULT WINAPI GetValue(TfEditCookie ec, ITfRange_ *pRange, VARIANT *pvarValue) override
    {
        if (!pvarValue || !tt_mem_writable(pvarValue, sizeof(VARIANT))) return E_INVALIDARG;
        tt_VariantInit(pvarValue);
        if (!pRange) return E_INVALIDARG;
        ContextImpl *c = lock_ctx();
        if (!c) return E_FAIL;
        if (!c->is_valid_cookie(ec)) { c->Release(); return TF_E_NOLOCK_; }
        c->Release();
        tt::SelfPin<PropertyImpl> self_pin(this);
        LONG s = 0, e = 0;
        if (!range_get_acp_bounds(pRange, &s, &e)) return E_INVALIDARG;
        PropVarRef vbox;
        ComBox<ITfPropertyStore_> store;
        bool found = false;
        pthread_mutex_lock(&lock_);
        for (const auto &sp : spans_) {
            if (s >= sp.start && e <= sp.end && (sp.end > sp.start || (s == sp.start && e == sp.end))) {
                found = true;
                if (sp.store) store = sp.store;
                else vbox = sp.val;
                break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!found) return S_FALSE;
        if (store) {
            auto *sh = store.detach();
            HRESULT hr = E_FAIL;
            {
                tt::UnwindUndo store_guard(sh, unref_com_holder<ITfPropertyStore_>);
                if (tt_probe_com_iface(sh->ptr, 6, true)) {
                    tt::AppCall app;
                    hr = sh->ptr->GetData(pvarValue);
                }
                store_guard.end();
            }
            unref_com_holder<ITfPropertyStore_>(sh);
            return hr;
        }
        if (!vbox) return S_OK;
        auto *vb = vbox.release_box();
        VARIANT snap {};
        tt_VariantInit(&snap);
        HRESULT hr = S_OK;
        {
            tt::UnwindUndo vb_guard(vb, PropVarRef::unref_box);
            hr = tt_VariantCopy(&snap, &vb->v);
            vb_guard.end();
        }
        PropVarRef::unref_box(vb);
        if (hr != S_OK) return hr;
        if (!ctf_poke(pvarValue, snap)) {
            tt_VariantClear(&snap);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetContext(ITfContext_ **ppContext) override
    {
        if (!ppContext || !tt_mem_writable(ppContext, sizeof(void *))) return E_INVALIDARG;
        *ppContext = nullptr;
        ContextImpl *c = lock_ctx();
        if (!c) return E_FAIL;
        *ppContext = c;
        return S_OK;
    }
    HRESULT WINAPI FindRange(TfEditCookie ec, ITfRange_ *pRange, ITfRange_ **ppRange, int aPos) override
    {
        if (!ppRange || !tt_mem_writable(ppRange, sizeof(void *))) return E_INVALIDARG;
        *ppRange = nullptr;
        if (!pRange) return E_INVALIDARG;
        ContextImpl *c = lock_ctx();
        if (!c) return E_FAIL;
        if (!c->is_valid_cookie(ec)) { c->Release(); return TF_E_NOLOCK_; }
        tt::SelfPin<PropertyImpl> self_pin(this);
        tt::UnwindUndo c_guard(c, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
        LONG s = 0, e = 0;
        if (!range_get_acp_bounds(pRange, &s, &e)) { c_guard.end(); c->Release(); return E_INVALIDARG; }
        c_guard.end();
        LONG pos = (aPos == 0) ? s : e;
        bool found = false;
        LONG fs = 0, fe = 0;
        pthread_mutex_lock(&lock_);
        for (const auto &sp : spans_) {
            if (pos >= sp.start && pos <= sp.end) {
                found = true; fs = sp.start; fe = sp.end; break;
            }
        }
        pthread_mutex_unlock(&lock_);
        if (!found) { c->Release(); return S_FALSE; }
        auto *r = new (std::nothrow) RangeImpl(c, fs, fe);
        c->Release();
        if (!r) return E_OUTOFMEMORY;
        ITfRange_ *out_r = r;
        if (!ctf_poke(ppRange, out_r)) { r->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetValueStore(TfEditCookie ec, ITfRange_ *pRange, ITfPropertyStore_ *pPropStore) override
    {
        if (read_only_) return E_ACCESSDENIED_;
        if (!pRange || !pPropStore || !tt_probe_com_iface(pPropStore, 6, true)) return E_INVALIDARG;
        ContextImpl *c = lock_ctx();
        if (!c) return E_FAIL;
        bool ok = c->is_valid_cookie(ec);
        c->Release();
        if (!ok) return TF_E_NOLOCK_;
        tt::SelfPin<PropertyImpl> self_pin(this);
        LONG s = 0, e = 0;
        if (!range_get_acp_bounds(pRange, &s, &e)) return E_INVALIDARG;
        ComBox<ITfPropertyStore_> box = retain_com(pPropStore, 6);
        if (!box) return E_OUTOFMEMORY;
        auto *drop = new (std::nothrow) std::vector<PropSpan>();
        if (!drop) return E_OUTOFMEMORY;
        PropSpan sp;
        sp.start = s; sp.end = e; sp.store = std::move(box);
        pthread_mutex_lock(&lock_);
        size_t ov = 0;
        for (const auto &cur : spans_) if (prop_spans_overlap(cur.start, cur.end, s, e)) ov++;
        if ((ov > 0 && !tt::try_vec_grow(*drop, ov)) ||
            (ov == 0 && !tt::try_vec_grow(spans_, spans_.size() + 1u))) {
            pthread_mutex_unlock(&lock_);
            delete drop;
            return E_OUTOFMEMORY;
        }
        for (auto it = spans_.begin(); it != spans_.end(); ) {
            if (prop_spans_overlap(it->start, it->end, s, e)) {
                drop->push_back(std::move(*it));
                it = spans_.erase(it);
            } else {
                ++it;
            }
        }
        spans_.push_back(std::move(sp));
        pthread_mutex_unlock(&lock_);
        drain_prop_spans(drop);
        return S_OK;
    }
    HRESULT WINAPI SetValue(TfEditCookie ec, ITfRange_ *pRange, const VARIANT *pvarValue) override
    {
        if (read_only_) return E_ACCESSDENIED_;
        if (!pRange || !pvarValue || !tt_mem_readable(pvarValue, sizeof(VARIANT))) return E_INVALIDARG;
        ContextImpl *c = lock_ctx();
        if (!c) return E_FAIL;
        bool ok = c->is_valid_cookie(ec);
        c->Release();
        if (!ok) return TF_E_NOLOCK_;
        tt::SelfPin<PropertyImpl> self_pin(this);
        LONG s = 0, e = 0;
        if (!range_get_acp_bounds(pRange, &s, &e)) return E_INVALIDARG;
        return set_span_value_internal(s, e, pvarValue);
    }
    HRESULT WINAPI Clear(TfEditCookie ec, ITfRange_ *pRange) override
    {
        if (read_only_) return E_ACCESSDENIED_;
        ContextImpl *c = lock_ctx();
        if (!c) return E_FAIL;
        bool ok = c->is_valid_cookie(ec);
        c->Release();
        if (!ok) return TF_E_NOLOCK_;
        tt::SelfPin<PropertyImpl> self_pin(this);
        LONG s = 0, e = 0;
        bool all = (pRange == nullptr);
        if (!all && !range_get_acp_bounds(pRange, &s, &e)) return E_INVALIDARG;
        auto *drop = new (std::nothrow) std::vector<PropSpan>();
        if (!drop) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        if (all) {
            drop->swap(spans_);
        } else {
            size_t ov = 0;
            for (const auto &cur : spans_) if (prop_spans_overlap(cur.start, cur.end, s, e)) ov++;
            if (ov && !tt::try_vec_grow(*drop, ov)) {
                pthread_mutex_unlock(&lock_);
                delete drop;
                return E_OUTOFMEMORY;
            }
            for (auto it = spans_.begin(); it != spans_.end(); ) {
                if (prop_spans_overlap(it->start, it->end, s, e)) {
                    drop->push_back(std::move(*it));
                    it = spans_.erase(it);
                } else {
                    ++it;
                }
            }
        }
        pthread_mutex_unlock(&lock_);
        drain_prop_spans(drop);
        return S_OK;
    }
};

class TrackPropertyImpl final : public tt::Com<TrackPropertyImpl, ITfReadOnlyProperty_> {
    LONG own_refs_ = 1;
    ContextImpl *ctx_;
    std::vector<ComBox<ITfReadOnlyProperty_>> tracked_;
public:
    TrackPropertyImpl(ContextImpl *ctx, std::vector<ComBox<ITfReadOnlyProperty_>> tracked)
        : ctx_(ctx), tracked_(std::move(tracked))
    {
        obj_inc();
        if (ctx_) ctx_->AddRef();
    }
    ~TrackPropertyImpl()
    {
        for (auto &b : tracked_) (void)b.detach();
        obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<TrackPropertyImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->tracked_.empty()) {
                auto *n = self->tracked_.back().detach();
                self->tracked_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            if (ContextImpl *c = self->ctx_) {
                self->ctx_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                c->Release();
            }
            retry.end();
        } else {
            for (auto &b : self->tracked_) (void)b.detach();
            self->ctx_ = nullptr;
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfReadOnlyProperty_ });
    }
    HRESULT WINAPI GetType(GUID *pguid) override
    {
        if (!pguid || !tt_mem_writable(pguid, sizeof(GUID))) return E_INVALIDARG;
        *pguid = GUID_NULL_;
        return S_OK;
    }
    HRESULT WINAPI EnumRanges(TfEditCookie ec, IEnumTfRanges_ **ppEnum, ITfRange_ *pTargetRange) override
    {
        (void)pTargetRange;
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        *ppEnum = nullptr;
        if (!ctx_ || !ctx_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
        auto *e = new (std::nothrow) TfObjEnum<IEnumTfRanges_, ITfRange_, &IID_IEnumTfRanges_>({});
        if (!e) return E_OUTOFMEMORY;
        *ppEnum = e;
        return S_OK;
    }
    HRESULT WINAPI GetValue(TfEditCookie ec, ITfRange_ *pRange, VARIANT *pvarValue) override
    {
        if (!pvarValue || !tt_mem_writable(pvarValue, sizeof(VARIANT))) return E_INVALIDARG;
        tt_VariantInit(pvarValue);
        if (!pRange) return E_INVALIDARG;
        if (!ctx_ || !ctx_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
        if (tracked_.empty()) return S_FALSE;
        tt::SelfPin<TrackPropertyImpl> self_pin(this);
        typedef SAFEARRAY *(WINAPI *sacv_t)(VARTYPE, LONG, ULONG);
        typedef HRESULT (WINAPI *sape_t)(SAFEARRAY *, LONG *, void *);
        typedef HRESULT (WINAPI *sad_t)(SAFEARRAY *);
        auto psacv = (sacv_t)MSCTF_CACHED_BUILTIN("oleaut32", "SafeArrayCreateVector");
        auto psape = (sape_t)MSCTF_CACHED_BUILTIN("oleaut32", "SafeArrayPutElement");
        auto psad  = (sad_t)MSCTF_CACHED_BUILTIN("oleaut32", "SafeArrayDestroy");
        if (!psacv || !psape || !psad) return E_FAIL;
        SAFEARRAY *sa = psacv(VT_VARIANT, 0, (ULONG)tracked_.size());
        if (!sa) return E_OUTOFMEMORY;
        tt::UnwindUndo sa_guard(sa, [](void *p) {
            auto d = (HRESULT (WINAPI *)(SAFEARRAY *))MSCTF_CACHED_BUILTIN("oleaut32", "SafeArrayDestroy");
            if (d && p) d(static_cast<SAFEARRAY *>(p));
        });
        for (ULONG i = 0; i < tracked_.size(); i++) {
            VARIANT v; tt_VariantInit(&v);
            if (tracked_[i] && tt_probe_com_iface(tracked_[i].get(), 6, true)) {
                tt::AppCall app;
                tracked_[i]->GetValue(ec, pRange, &v);
            }
            LONG idx = (LONG)i;
            HRESULT hr = psape(sa, &idx, &v);
            tt_VariantClear(&v);
            if (hr < 0) {
                sa_guard.end();
                psad(sa);
                return hr;
            }
        }
        sa_guard.end();
        VARIANT outv {};
        tt_VariantInit(&outv);
        outv.vt = (VARTYPE)(VT_ARRAY | VT_VARIANT);
        outv.parray = sa;
        if (!ctf_poke(pvarValue, outv)) {
            psad(sa);
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI GetContext(ITfContext_ **ppContext) override
    {
        if (!ppContext || !tt_mem_writable(ppContext, sizeof(void *))) return E_INVALIDARG;
        *ppContext = nullptr;
        if (!ctx_) return E_FAIL;
        ctx_->AddRef();
        *ppContext = ctx_;
        return S_OK;
    }
};

class RangeBackupImpl final : public tt::Com<RangeBackupImpl, ITfRangeBackup_> {
    LONG own_refs_ = 1;
    ContextImpl *ctx_;
    ComBox<ITfRange_> orig_range_;
    LONG start_;
    LONG end_;
    std::u16string text_;
public:
    RangeBackupImpl(ContextImpl *ctx, ComBox<ITfRange_> orig_range, LONG start, LONG end, std::u16string text)
        : ctx_(ctx), orig_range_(std::move(orig_range)), start_(start), end_(end), text_(std::move(text))
    {
        obj_inc();
        if (ctx_) ctx_->AddRef();
    }
    ~RangeBackupImpl()
    {
        (void)orig_range_.detach();
        obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<RangeBackupImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            if (auto *n = self->orig_range_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            if (ContextImpl *c = self->ctx_) {
                self->ctx_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                c->Release();
            }
            retry.end();
        } else {
            (void)self->orig_range_.detach();
            self->ctx_ = nullptr;
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfRangeBackup_ });
    }
    HRESULT WINAPI Restore(TfEditCookie ec, ITfRange_ *pRange) override
    {
        if (!ctx_ || !ctx_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
        tt::SelfPin<RangeBackupImpl> self_pin(this);
        ITfRange_ *target = pRange ? pRange : (orig_range_ ? orig_range_.get() : nullptr);
        if (!target || !tt_probe_com_iface(target, 5, true)) return E_INVALIDARG;
        void *q = nullptr;
        HRESULT qhr = ctf_qi_local(target, IID_ITfRangeACP_, &q);
        if (qhr == S_OK && q) {
            auto *ra = (ITfRangeACP_ *)q;
            {
                tt::UnwindUndo ra_guard(ra, [](void *p) { com_safe_release(static_cast<ITfRangeACP_ *>(p)); });
                if (tt_probe_com_iface(ra, 27, true)) {
                    tt::AppCall app;
                    ra->SetExtent(start_, end_ >= start_ ? (end_ - start_) : 0);
                }
                ra_guard.end();
            }
            com_safe_release(ra);
        }
        HRESULT hr = S_OK;
        size_t tlen = text_.size();
        WCHAR *gtext = (WCHAR *)tt_heap_alloc((tlen + 1) * sizeof(WCHAR), false);
        if (!gtext) return E_OUTOFMEMORY;
        if (tlen) memcpy(gtext, text_.data(), tlen * sizeof(WCHAR));
        gtext[tlen] = 0;
        {
            tt::UnwindUndo text_guard(gtext, tt_heap_free);
            {
                tt::AppCall app;
                hr = target->SetText(ec, 0, gtext, (LONG)tlen);
            }
            text_guard.end();
        }
        tt_heap_free(gtext);
        return hr;
    }
};

/* Shared property serialization helper (used by both ITextStoreACPServices and ITfContextOwnerServices). */
static HRESULT context_serialize_property(ContextImpl *ctx, ITfProperty_ *pProp, ITfRange_ *pRange,
                                          TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream)
{
    if (!pProp || !pRange || !pHdr || !pStream) return E_INVALIDARG;
    if (!tt_mem_writable(pHdr, sizeof(TF_PERSISTENT_PROPERTY_HEADER_ACP_))) return E_INVALIDARG;
    if (!tt_probe_com_iface(pProp, 6, true) || !tt_probe_com_iface(pRange, 4, true) ||
        !tt_probe_com_iface(pStream, 5, true))
        return E_INVALIDARG;
    GUID gtype{};
    {
        tt::AppCall app;
        HRESULT hr = pProp->GetType(&gtype);
        if (hr < 0) return hr;
    }
    LONG s = 0, e = 0;
    if (!range_get_acp_bounds(pRange, &s, &e)) return E_INVALIDARG;
    VARIANT val; tt_VariantInit(&val);
    TfEditCookie ec = ctx ? ctx->current_active_cookie() : 0;
    if (ec) {
        tt::AppCall app;
        pProp->GetValue(ec, pRange, &val);
    }
    BYTE *wire_buf = nullptr;
    size_t wire_len = 0;
    uint16_t vt = (uint16_t)val.vt;
    if (val.vt == VT_BSTR && val.bstrVal) {
        size_t slen = 0;
        if (!tt_peek_len(val.bstrVal, &slen)) {
            tt_VariantClear(&val);
            return E_INVALIDARG;
        }
        if (slen > (size_t)((UINT32_MAX - 6u) / 2u)) {
            tt_VariantClear(&val);
            return E_OUTOFMEMORY;
        }
        uint32_t blen = (uint32_t)(slen * 2u);
        size_t total = 6u + (size_t)blen;
        wire_buf = (BYTE *)tt_heap_alloc(total, false);
        if (!wire_buf) {
            tt_VariantClear(&val);
            return E_OUTOFMEMORY;
        }
        wire_buf[0] = (BYTE)(vt & 0xFF);
        wire_buf[1] = (BYTE)(vt >> 8);
        for (int i = 0; i < 4; i++) wire_buf[2 + i] = (BYTE)((blen >> (i * 8)) & 0xFF);
        if (blen && !tt_peek_copy(wire_buf + 6, val.bstrVal, blen)) {
            tt_heap_free(wire_buf);
            tt_VariantClear(&val);
            return E_INVALIDARG;
        }
        wire_len = total;
    } else {
        wire_buf = (BYTE *)tt_heap_alloc(16, false);
        if (!wire_buf) {
            tt_VariantClear(&val);
            return E_OUTOFMEMORY;
        }
        wire_buf[wire_len++] = (BYTE)(vt & 0xFF);
        wire_buf[wire_len++] = (BYTE)(vt >> 8);
        if (val.vt == VT_I4 || val.vt == VT_UI4 || val.vt == VT_ERROR) {
            uint32_t u = (uint32_t)val.lVal;
            for (int i = 0; i < 4; i++) wire_buf[wire_len++] = (BYTE)((u >> (i * 8)) & 0xFF);
        } else if (val.vt == VT_BOOL || val.vt == VT_I2 || val.vt == VT_UI2) {
            uint16_t u = (uint16_t)val.iVal;
            wire_buf[wire_len++] = (BYTE)(u & 0xFF);
            wire_buf[wire_len++] = (BYTE)(u >> 8);
        }
    }
    size_t written_sz = 0;
    HRESULT whr = S_OK;
    {
        tt::UnwindUndo wire_guard(wire_buf, tt_heap_free);
        tt_VariantClear(&val);
        whr = tt_istream_write_exact(pStream, wire_buf, wire_len, &written_sz, E_FAIL, false, true);
        wire_guard.end();
    }
    tt_heap_free(wire_buf);
    if (whr < 0) return whr;
    TF_PERSISTENT_PROPERTY_HEADER_ACP_ hdr {};
    hdr.guidType = gtype;
    hdr.ichStart = s;
    hdr.cch = e >= s ? (e - s) : 0;
    hdr.cb = (ULONG)written_sz;
    hdr.dwPrivate = 0;
    hdr.clsidTIP = GUID_NULL_;
    return ctf_poke(pHdr, hdr) ? S_OK : E_POINTER;
}

static HRESULT context_unserialize_property(ContextImpl *ctx, ITfProperty_ *pProp,
                                            const TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr,
                                            void *pStream, ITfPersistentPropertyLoaderACP_ *pLoader)
{
    if (!pProp || !pHdr || (!pStream && !pLoader)) return E_INVALIDARG;
    if (!tt_mem_readable(pHdr, sizeof(TF_PERSISTENT_PROPERTY_HEADER_ACP_))) return E_INVALIDARG;
    if (!tt_probe_com_iface(pProp, 10, true)) return E_INVALIDARG;
    TF_PERSISTENT_PROPERTY_HEADER_ACP_ hdr = *pHdr;
    if (hdr.ichStart < 0 || hdr.cch < 0) return E_INVALIDARG;
    LONG end = 0;
    if (__builtin_add_overflow(hdr.ichStart, hdr.cch, &end)) return E_INVALIDARG;

    ISeqStream_ *stm = (ISeqStream_ *)pStream;
    bool owned_stm = false;
    if (!stm && pLoader) {
        if (!tt_probe_com_iface(pLoader, 4, true)) return E_INVALIDARG;
        struct LoadStage { TF_PERSISTENT_PROPERTY_HEADER_ACP_ hdr; void *loaded; };
        auto *ls = static_cast<LoadStage *>(tt_heap_alloc(sizeof(LoadStage), true));
        if (!ls) return E_OUTOFMEMORY;
        ls->hdr = hdr;
        tt::UnwindUndo ls_guard(ls, tt_heap_free);
        HRESULT lhr = E_FAIL;
        {
            tt::AppCall app;
            lhr = pLoader->LoadProperty(&ls->hdr, &ls->loaded);
        }
        void *loaded = ls->loaded;
        ls_guard.end();
        tt_heap_free(ls);
        if (lhr < 0 || !loaded) return lhr < 0 ? lhr : E_FAIL;
        stm = (ISeqStream_ *)loaded;
        owned_stm = true;
    }
    if (!tt_probe_com_iface(stm, 5, true)) {
        if (owned_stm) com_safe_release(stm);
        return E_INVALIDARG;
    }
    auto *wire_tb = hdr.cb > 0 ? new (std::nothrow) tt::TryBuf() : nullptr;
    if (hdr.cb > 0 && !wire_tb) {
        if (owned_stm) com_safe_release(stm);
        return E_OUTOFMEMORY;
    }
    HRESULT rhr = S_OK;
    bool oom = false;
    {
        tt::UnwindUndo tb_guard(wire_tb, [](void *p) { delete static_cast<tt::TryBuf *>(p); });
        if (hdr.cb > 0) {
            tt::UnwindUndo stm_guard(owned_stm ? (void *)stm : nullptr, [](void *p) { if (p && !tt_unwind_ending) com_safe_release(static_cast<ISeqStream_ *>(p)); });
            uint8_t chunk[16384];
            ULONG rem = hdr.cb;
            while (rem > 0) {
                size_t want = rem < sizeof(chunk) ? (size_t)rem : sizeof(chunk);
                size_t got = 0;
                rhr = tt_istream_read_exact(stm, chunk, want, &got, S_FALSE, false, true);
                if (rhr < 0) break;
                if (got && !wire_tb->append(chunk, got)) { oom = true; break; }
                if (got < want || rhr == S_FALSE) break;
                rem -= (ULONG)got;
            }
            stm_guard.end();
        }
        if (owned_stm) com_safe_release(stm);
        tb_guard.end();
    }
    if (rhr < 0) { delete wire_tb; return rhr; }
    if (oom) { delete wire_tb; return E_OUTOFMEMORY; }
    size_t got = wire_tb ? wire_tb->size() : 0;
    const BYTE *wire = wire_tb ? reinterpret_cast<const BYTE *>(wire_tb->data()) : nullptr;
    if (got < 2) { delete wire_tb; return S_OK; }

    VARIANT val; tt_VariantInit(&val);
    uint16_t vt = (uint16_t)wire[0] | ((uint16_t)wire[1] << 8);
    if ((vt == VT_I4 || vt == VT_UI4 || vt == VT_ERROR) && got >= 6) {
        val.vt = vt;
        uint32_t u = (uint32_t)wire[2] | ((uint32_t)wire[3] << 8) | ((uint32_t)wire[4] << 16) | ((uint32_t)wire[5] << 24);
        val.lVal = (LONG)u;
    } else if ((vt == VT_BOOL || vt == VT_I2 || vt == VT_UI2) && got >= 4) {
        val.vt = vt;
        val.iVal = (SHORT)((uint16_t)wire[2] | ((uint16_t)wire[3] << 8));
    } else if (vt == VT_BSTR && got >= 6) {
        constexpr uint32_t kMaxBstrBytes = UINT32_MAX - 6u;
        uint32_t blen = (uint32_t)wire[2] | ((uint32_t)wire[3] << 8) | ((uint32_t)wire[4] << 16) | ((uint32_t)wire[5] << 24);
        if (blen <= got - 6 && (blen & 1u) == 0 && blen <= kMaxBstrBytes) {
            BSTR bs = tt_alloc_bstr((const WCHAR *)(wire + 6), (size_t)(blen / 2u));
            if (!bs) { delete wire_tb; return E_OUTOFMEMORY; }
            val.vt = VT_BSTR;
            val.bstrVal = bs;
        }
    }
    delete wire_tb;
    TfEditCookie ec = ctx ? ctx->current_active_cookie() : 0;
    if (val.vt != VT_EMPTY && ctx && ec) {
        auto *r = new (std::nothrow) RangeImpl(ctx, hdr.ichStart, end);
        if (r) {
            tt::UnwindUndo bstr_guard(val.vt == VT_BSTR ? (void *)val.bstrVal : nullptr,
                                      [](void *p) { if (p) tt_SysFreeString((BSTR)p); });
            tt::UnwindUndo range_guard(r, [](void *p) { static_cast<RangeImpl *>(p)->Release(); });
            {
                tt::AppCall app;
                pProp->SetValue(ec, r, &val);
            }
            range_guard.end();
            r->Release();
            bstr_guard.end();
        }
    }
    tt_VariantClear(&val);
    return S_OK;
}

ContextImpl::~ContextImpl()
{
    for (auto &e : pending_sessions_) (void)e.pes.detach();
    pending_sessions_.clear();
    for (auto &s : drop_sinks_) (void)s.detach();
    drop_sinks_.clear();
    (void)text_store_.detach();
    (void)owner_comp_sink_.detach();
    sinks_.detach_all_no_release();
    pthread_mutex_destroy(&lock_);
    obj_dec();
}

[[gnu::noinline, gnu::cold]] void ContextImpl::destroy(void *p)
{
    auto *self = static_cast<ContextImpl *>(p);
    if (!self || tt_unwind_ending) return;
    pthread_mutex_lock(&g_ctx_sub_lock);
    if (!self->compositions_.empty()) {
        (void)tt::try_vec_grow(self->drop_sinks_, self->drop_sinks_.size() + self->compositions_.size());
        for (auto *c : self->compositions_) if (c) c->detach_ctx_locked(&self->drop_sinks_);
        self->compositions_.clear();
    }
    for (auto &kv : self->props_) if (kv.second) kv.second->detach_ctx_locked();
    self->props_.clear();
    for (auto &kv : self->app_props_) if (kv.second) kv.second->detach_ctx_locked();
    self->app_props_.clear();
    pthread_mutex_unlock(&g_ctx_sub_lock);

    pthread_mutex_lock(&g_dm_ctx_lock);
    if (self->dm_) {
        self->dm_->unregister_ctx_locked(self);
        self->dm_ = nullptr;
    }
    pthread_mutex_unlock(&g_dm_ctx_lock);

    tt::UnwindUndo retry(self, destroy);
    while (!self->drop_sinks_.empty()) {
        auto *sh = self->drop_sinks_.back().detach();
        self->drop_sinks_.pop_back();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (sh) sh->release();
    }
    while (!self->pending_sessions_.empty()) {
        auto *ph = self->pending_sessions_.front().pes.detach();
        self->pending_sessions_.pop_front();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (ph) ph->release();
    }
    self->ime_queue_.clear();
    self->ime_clear_pending_ = false;
    self->ime_sess_pending_ = false;
    self->wl_ime_.active = false;
    if (CompositionImpl *c = self->wl_ime_.comp) {
        self->wl_ime_.comp = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        release_composition(c);
    }
    if (AcpSinkImpl *sink = self->acp_sink_) {
        self->acp_sink_ = nullptr;
        self->store_advised_ = false;
        sink->detach_ctx();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        sink->Release();
    }
    if (auto *oh = self->owner_comp_sink_.detach()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        oh->release();
    }
    if (auto *ah = self->text_store_.detach()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        ah->release();
    }
    ComBox<IUnknown> s;
    while (self->sinks_.pop_one(s)) {
        auto *sh = s.detach();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (sh) sh->release();
    }
    if (CompartmentMgrImpl *cm = self->comp_mgr_) {
        self->comp_mgr_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        cm->Release();
    }
    retry.end();
    delete self;
}

void ContextImpl::unregister_composition_locked(CompositionImpl *c)
{
    compositions_.erase(std::remove(compositions_.begin(), compositions_.end(), c), compositions_.end());
}

void ContextImpl::unregister_property_locked(PropertyImpl *p, bool app_prop, const GUID &g)
{
    auto &m = app_prop ? app_props_ : props_;
    auto it = m.find(g);
    if (it != m.end() && it->second == p) m.erase(it);
}

HRESULT WINAPI ContextImpl::ContextCompositionTearOff::StartComposition(
    TfEditCookie ecWrite, ITfRange_ *pCompositionRange, ITfCompositionSink_ *pSink, ITfComposition_ **ppComposition)
{
    if (!ppComposition || !tt_mem_writable(ppComposition, sizeof(void *))) return E_INVALIDARG;
    *ppComposition = nullptr;
    if (!pCompositionRange) return E_INVALIDARG;
    if (!o_->is_valid_cookie(ecWrite)) return TF_E_NOLOCK_;
    tt::SelfPin<ContextImpl> self_pin(o_);
    LONG s = 0, e = 0;
    if (!range_get_acp_bounds(pCompositionRange, &s, &e)) return E_INVALIDARG;
    ComBox<ITfCompositionSink_> sink_box;
    if (pSink) {
        sink_box = retain_com(pSink, 4);
        if (!sink_box) return E_INVALIDARG;
    }
    auto *comp = new (std::nothrow) CompositionImpl(o_, s, e, GUID_NULL_, std::move(sink_box));
    if (!comp) return E_OUTOFMEMORY;
    BOOL owner_ok = TRUE;
    if (!o_->notify_owner_start_comp(comp, &owner_ok) || !owner_ok) {
        comp->Release();
        return S_OK;
    }
    pthread_mutex_lock(&g_ctx_sub_lock);
    if (!tt::try_vec_grow(o_->compositions_, o_->compositions_.size() + 1u)) {
        pthread_mutex_unlock(&g_ctx_sub_lock);
        comp->Release();
        return E_OUTOFMEMORY;
    }
    o_->compositions_.push_back(comp);
    pthread_mutex_unlock(&g_ctx_sub_lock);
    ITfComposition_ *out_c = comp;
    if (!ctf_poke(ppComposition, out_c)) {
        pthread_mutex_lock(&g_ctx_sub_lock);
        o_->unregister_composition_locked(comp);
        pthread_mutex_unlock(&g_ctx_sub_lock);
        comp->Release();
        return E_POINTER;
    }
    return S_OK;
}

HRESULT WINAPI ContextImpl::ContextCompositionTearOff::EnumCompositions(IEnumITfCompositionView_ **ppEnum)
{
    if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
    *ppEnum = nullptr;
    std::vector<CompositionImpl *> alive;
    pthread_mutex_lock(&g_ctx_sub_lock);
    if (!o_->compositions_.empty() && !tt::try_vec_grow(alive, o_->compositions_.size())) {
        pthread_mutex_unlock(&g_ctx_sub_lock);
        return E_OUTOFMEMORY;
    }
    for (auto *c : o_->compositions_) {
        if (c && c->try_addref()) alive.push_back(c);
    }
    pthread_mutex_unlock(&g_ctx_sub_lock);
    std::vector<ITfCompositionView_ *> views;
    views.reserve(alive.size());
    for (auto *c : alive) views.push_back(c->view_iface());
    auto *e = new (std::nothrow) TfObjEnum<IEnumITfCompositionView_, ITfCompositionView_, &IID_IEnumITfCompositionView_>(views);
    for (auto *c : alive) c->Release();
    if (!e) return E_OUTOFMEMORY;
    *ppEnum = e;
    return S_OK;
}

HRESULT WINAPI ContextImpl::ContextCompositionTearOff::FindComposition(
    TfEditCookie ecRead, ITfRange_ *pTestRange, IEnumITfCompositionView_ **ppEnum)
{
    if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
    *ppEnum = nullptr;
    if (!o_->is_valid_cookie(ecRead)) return TF_E_NOLOCK_;
    if (!pTestRange) return EnumCompositions(ppEnum);
    tt::SelfPin<ContextImpl> self_pin(o_);
    LONG s = 0, e = 0;
    if (!range_get_acp_bounds(pTestRange, &s, &e)) return E_INVALIDARG;
    std::vector<CompositionImpl *> alive;
    pthread_mutex_lock(&g_ctx_sub_lock);
    if (!o_->compositions_.empty() && !tt::try_vec_grow(alive, o_->compositions_.size())) {
        pthread_mutex_unlock(&g_ctx_sub_lock);
        return E_OUTOFMEMORY;
    }
    for (auto *c : o_->compositions_) {
        if (c && c->try_addref()) alive.push_back(c);
    }
    pthread_mutex_unlock(&g_ctx_sub_lock);
    std::vector<ITfCompositionView_ *> views;
    views.reserve(alive.size());
    for (auto *c : alive) {
        if (c->overlaps(s, e)) views.push_back(c->view_iface());
    }
    auto *en = new (std::nothrow) TfObjEnum<IEnumITfCompositionView_, ITfCompositionView_, &IID_IEnumITfCompositionView_>(views);
    for (auto *c : alive) c->Release();
    if (!en) return E_OUTOFMEMORY;
    IEnumITfCompositionView_ *out_en = en;
    if (!ctf_poke(ppEnum, out_en)) { en->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT WINAPI ContextImpl::ContextCompositionTearOff::TakeOwnership(
    TfEditCookie ecWrite, ITfCompositionView_ *pComposition, ITfCompositionSink_ *pSink, ITfComposition_ **ppComposition)
{
    if (!ppComposition || !tt_mem_writable(ppComposition, sizeof(void *))) return E_INVALIDARG;
    *ppComposition = nullptr;
    if (!pComposition || !tt_probe_com_iface(pComposition, 5, true)) return E_INVALIDARG;
    if (!o_->is_valid_cookie(ecWrite)) return TF_E_NOLOCK_;
    tt::SelfPin<ContextImpl> self_pin(o_);
    ComBox<ITfCompositionSink_> sink_box;
    if (pSink) {
        sink_box = retain_com(pSink, 4);
        if (!sink_box) return E_INVALIDARG;
    }
    CompositionImpl *found = nullptr;
    pthread_mutex_lock(&g_ctx_sub_lock);
    for (auto *c : o_->compositions_) {
        if (c && c->view_iface() == pComposition && c->try_addref()) {
            found = c;
            break;
        }
    }
    pthread_mutex_unlock(&g_ctx_sub_lock);
    if (!found) return E_INVALIDARG;
    found->swap_sink(ecWrite, std::move(sink_box));
    ITfComposition_ *out_c = found;
    if (!ctf_poke(ppComposition, out_c)) { found->Release(); return E_POINTER; }
    return S_OK;
}

HRESULT WINAPI ContextImpl::ContextCompositionTearOff::TerminateComposition(ITfCompositionView_ *pComposition)
{
    struct TargetGuard {
        std::vector<CompositionImpl *> v;
        size_t idx = 0;
        void drain()
        {
            while (idx < v.size()) {
                CompositionImpl *c = v[idx++];
                c->Release();
            }
        }
        static void cleanup(void *p)
        {
            auto *g = static_cast<TargetGuard *>(p);
            if (!g) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo rearm(g, cleanup);
                g->drain();
                rearm.end();
            }
            delete g;
        }
    };
    auto *tg = new (std::nothrow) TargetGuard();
    if (!tg) return E_OUTOFMEMORY;
    TfEditCookie ec = o_->current_active_cookie();
    pthread_mutex_lock(&g_ctx_sub_lock);
    if (!o_->compositions_.empty() && !tt::try_vec_grow(tg->v, o_->compositions_.size())) {
        pthread_mutex_unlock(&g_ctx_sub_lock);
        delete tg;
        return E_OUTOFMEMORY;
    }
    for (auto *c : o_->compositions_) {
        if (c && (!pComposition || c->view_iface() == pComposition) && c->try_addref())
            tg->v.push_back(c);
    }
    pthread_mutex_unlock(&g_ctx_sub_lock);
    tt::UnwindUndo guard(tg, TargetGuard::cleanup);
    while (tg->idx < tg->v.size()) {
        CompositionImpl *c = tg->v[tg->idx];
        c->terminate_now(ec);
        tg->idx++;
        c->Release();
    }
    guard.end();
    delete tg;
    return S_OK;
}

HRESULT WINAPI ContextImpl::ContextOwnerServicesTearOff::Serialize(
    ITfProperty_ *pProp, ITfRange_ *pRange, TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream)
{
    return context_serialize_property(o_, pProp, pRange, pHdr, pStream);
}

HRESULT WINAPI ContextImpl::ContextOwnerServicesTearOff::Unserialize(
    ITfProperty_ *pProp, const TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream, ITfPersistentPropertyLoaderACP_ *pLoader)
{
    return context_unserialize_property(o_, pProp, pHdr, pStream, pLoader);
}

HRESULT WINAPI ContextImpl::GetProperty(const GUID &guidProp, ITfProperty_ **ppProp)
{
    if (!ppProp || !tt_mem_writable(ppProp, sizeof(void *))) return E_INVALIDARG;
    *ppProp = nullptr;
    GUID g{};
    if (!SinkTable::read_refguid(guidProp, &g)) return E_INVALIDARG;
    PropertyImpl *found = nullptr;
    pthread_mutex_lock(&g_ctx_sub_lock);
    auto it = props_.find(g);
    if (it != props_.end() && it->second->try_addref()) found = it->second;
    pthread_mutex_unlock(&g_ctx_sub_lock);
    if (found) { *ppProp = found; return S_OK; }
    auto *cand = new (std::nothrow) PropertyImpl(this, g, false);
    if (!cand) return E_OUTOFMEMORY;
    pthread_mutex_lock(&g_ctx_sub_lock);
    auto it2 = props_.find(g);
    if (it2 != props_.end() && it2->second->try_addref()) {
        found = it2->second;
        cand->detach_ctx_locked();
    } else {
        if (it2 == props_.end() && !ctf_map_can_insert(props_)) {
            cand->detach_ctx_locked();
            pthread_mutex_unlock(&g_ctx_sub_lock);
            cand->Release();
            return E_OUTOFMEMORY;
        }
        props_[g] = cand;
        found = cand;
    }
    pthread_mutex_unlock(&g_ctx_sub_lock);
    if (found != cand) cand->Release();
    *ppProp = found;
    return S_OK;
}

HRESULT WINAPI ContextImpl::GetAppProperty(const GUID &guidProp, ITfReadOnlyProperty_ **ppProp)
{
    if (!ppProp || !tt_mem_writable(ppProp, sizeof(void *))) return E_INVALIDARG;
    *ppProp = nullptr;
    GUID g{};
    if (!SinkTable::read_refguid(guidProp, &g)) return E_INVALIDARG;
    PropertyImpl *found = nullptr;
    pthread_mutex_lock(&g_ctx_sub_lock);
    auto it = app_props_.find(g);
    if (it != app_props_.end() && it->second->try_addref()) found = it->second;
    pthread_mutex_unlock(&g_ctx_sub_lock);
    if (found) { *ppProp = found; return S_OK; }
    auto *cand = new (std::nothrow) PropertyImpl(this, g, true);
    if (!cand) return E_OUTOFMEMORY;
    pthread_mutex_lock(&g_ctx_sub_lock);
    auto it2 = app_props_.find(g);
    if (it2 != app_props_.end() && it2->second->try_addref()) {
        found = it2->second;
        cand->detach_ctx_locked();
    } else {
        if (it2 == app_props_.end() && !ctf_map_can_insert(app_props_)) {
            cand->detach_ctx_locked();
            pthread_mutex_unlock(&g_ctx_sub_lock);
            cand->Release();
            return E_OUTOFMEMORY;
        }
        app_props_[g] = cand;
        found = cand;
    }
    pthread_mutex_unlock(&g_ctx_sub_lock);
    if (found != cand) cand->Release();
    *ppProp = found;
    return S_OK;
}

HRESULT WINAPI ContextImpl::TrackProperties(
    const GUID **prgProp, ULONG cProp, const GUID **prgAppProp, ULONG cAppProp, ITfReadOnlyProperty_ **ppProperty)
{
    if (!ppProperty || !tt_mem_writable(ppProperty, sizeof(void *))) return E_INVALIDARG;
    *ppProperty = nullptr;
    if (cProp > 0 && (!prgProp || !tt_probe_read_array(prgProp, cProp, sizeof(const GUID *)))) return E_INVALIDARG;
    if (cAppProp > 0 && (!prgAppProp || !tt_probe_read_array(prgAppProp, cAppProp, sizeof(const GUID *)))) return E_INVALIDARG;
    size_t total = 0;
    if (!tt::checked_add((size_t)cProp, (size_t)cAppProp, &total)) return E_OUTOFMEMORY;
    std::vector<ComBox<ITfReadOnlyProperty_>> tracked;
    if (total && !tt::try_vec_grow(tracked, total)) return E_OUTOFMEMORY;
    for (ULONG i = 0; i < cProp; i++) {
        const GUID *gp = prgProp[i];
        if (!gp || !tt_mem_readable(gp, sizeof(GUID))) return E_INVALIDARG;
        ITfProperty_ *p = nullptr;
        HRESULT hr = GetProperty(*gp, &p);
        if (hr < 0) return hr;
        tracked.push_back(adopt_com<ITfReadOnlyProperty_>(p));
    }
    for (ULONG i = 0; i < cAppProp; i++) {
        const GUID *gp = prgAppProp[i];
        if (!gp || !tt_mem_readable(gp, sizeof(GUID))) return E_INVALIDARG;
        ITfReadOnlyProperty_ *p = nullptr;
        HRESULT hr = GetAppProperty(*gp, &p);
        if (hr < 0) return hr;
        tracked.push_back(adopt_com<ITfReadOnlyProperty_>(p));
    }
    auto *tp = new (std::nothrow) TrackPropertyImpl(this, std::move(tracked));
    if (!tp) return E_OUTOFMEMORY;
    *ppProperty = tp;
    return S_OK;
}

HRESULT WINAPI ContextImpl::EnumProperties(IEnumTfProperties_ **ppEnum)
{
    if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
    *ppEnum = nullptr;
    std::vector<ITfProperty_ *> alive;
    pthread_mutex_lock(&g_ctx_sub_lock);
    if (!props_.empty() && !tt::try_vec_grow(alive, props_.size())) {
        pthread_mutex_unlock(&g_ctx_sub_lock);
        return E_OUTOFMEMORY;
    }
    for (auto &kv : props_) {
        if (kv.second && kv.second->try_addref()) alive.push_back(kv.second);
    }
    pthread_mutex_unlock(&g_ctx_sub_lock);
    auto *e = new (std::nothrow) TfObjEnum<IEnumTfProperties_, ITfProperty_, &IID_IEnumTfProperties_>(alive);
    for (auto *p : alive) p->Release();
    if (!e) return E_OUTOFMEMORY;
    *ppEnum = e;
    return S_OK;
}

HRESULT WINAPI ContextImpl::CreateRangeBackup(TfEditCookie ec, ITfRange_ *pRange, ITfRangeBackup_ **ppBackup)
{
    if (!ppBackup || !tt_mem_writable(ppBackup, sizeof(void *))) return E_INVALIDARG;
    *ppBackup = nullptr;
    if (!is_valid_cookie(ec)) return TF_E_NOLOCK_;
    if (!pRange || !tt_probe_com_iface(pRange, 5, true)) return E_INVALIDARG;
    RangeBackupImpl *bk = nullptr;
    {
        tt::SelfPin<ContextImpl> self_pin(this);
        LONG s = 0, e = 0;
        if (!range_get_acp_bounds(pRange, &s, &e)) return E_INVALIDARG;
        WCHAR buf[256] = {};
        ULONG got = 0;
        {
            tt::AppCall app;
            pRange->GetText(ec, 0, buf, 255, &got);
        }
        if (got > 255) got = 255;
        std::u16string txt((const char16_t *)buf, got);
        ComBox<ITfRange_> rbox = retain_com(pRange, 5);
        bk = new (std::nothrow) RangeBackupImpl(this, std::move(rbox), s, e, std::move(txt));
    }
    if (!bk) return E_OUTOFMEMORY;
    ITfRangeBackup_ *out_bk = bk;
    if (!ctf_poke(ppBackup, out_bk)) { bk->Release(); return E_POINTER; }
    return S_OK;
}

/* Deferred RangeImpl / AcpSinkImpl / ContextImpl / DocumentMgrImpl methods */
RangeImpl::RangeImpl(ContextImpl *ctx, LONG start, LONG end)
    : ctx_(ctx), start_(start), end_(end)
{
    obj_inc();
    if (ctx_) ctx_->AddRef();
}
RangeImpl::~RangeImpl()
{
    obj_dec();
}
[[gnu::noinline, gnu::cold]] void RangeImpl::destroy(void *p)
{
    auto *self = static_cast<RangeImpl *>(p);
    if (!self || tt_unwind_ending) return;
    if (ContextImpl *c = self->ctx_) {
        tt::UnwindUndo retry(self, destroy);
        self->ctx_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        c->Release();
        retry.end();
    }
    delete self;
}
static bool range_bounds_of(ITfRange_ *pRange, LONG *out_start, LONG *out_end)
{
    if (!pRange || !tt_probe_com_iface(pRange, 3, true)) return false;
    void *pv = nullptr;
    HRESULT hr = ctf_qi_local(pRange, IID_ITfRangeACP_, &pv);
    if (hr < 0 || !pv) return false;
    auto *acp = static_cast<ITfRangeACP_ *>(pv);
    LONG s = 0, len = 0;
    HRESULT ghr = E_FAIL;
    {
        tt::UnwindUndo r_guard(acp, [](void *p) { com_safe_release(static_cast<ITfRangeACP_ *>(p)); });
        if (tt_probe_com_slots(acp, {25}, true)) {
            tt::AppCall app;
            ghr = acp->GetExtent(&s, &len);
        }
        r_guard.end();
    }
    com_safe_release(acp);
    if (ghr < 0 || s < 0 || len < 0) return false;
    LONG e = 0;
    if (__builtin_add_overflow(s, len, &e)) return false;
    *out_start = s;
    *out_end = e;
    return true;
}

HRESULT WINAPI RangeImpl::GetText(TfEditCookie ec, DWORD dwFlags, WCHAR *pchText, ULONG cchMax, ULONG *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(ULONG))) return E_INVALIDARG;
    *pcch = 0;
    if (cchMax > 0) {
        size_t bytes = 0;
        if (!pchText || __builtin_mul_overflow((size_t)cchMax, sizeof(WCHAR), &bytes) || !tt_mem_writable(pchText, bytes))
            return E_INVALIDARG;
    }
    ComBox<ITextStoreACP_> acp = ctx_ ? ctx_->retain_text_store() : ComBox<ITextStoreACP_>{};
    if (!acp) {
        if (pchText && cchMax > 0) pchText[0] = 0;
        return S_OK;
    }
    if (!ctx_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
    if (!tt_probe_com_slots(acp.get(), {10}, true)) return E_FAIL;
    auto *ah = acp.detach();
    tt::SelfPin<RangeImpl> self_pin(this);
    ULONG ret = 0;
    LONG next_acp = start_;
    HRESULT hr = E_FAIL;
    {
        tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
        {
            tt::AppCall app;
            hr = ah->ptr->GetText(start_, end_, pchText, cchMax, &ret, nullptr, 0, nullptr, &next_acp);
        }
        acp_guard.end();
    }
    unref_com_holder<ITextStoreACP_>(ah);
    if (hr >= 0) {
        if ((dwFlags & 1u /* TF_TF_MOVESTART */) && next_acp >= start_)
            start_ = next_acp <= end_ ? next_acp : end_;
        if (!ctf_poke(pcch, ret)) hr = E_POINTER;
    }
    return hr;
}

HRESULT WINAPI RangeImpl::SetText(TfEditCookie ec, DWORD dwFlags, const WCHAR *pchText, LONG cch)
{
    ULONG ucch = 0;
    if (cch < 0) {
        if (!pchText) return E_INVALIDARG;
        size_t slen = 0;
        if (!tt_safe_cwcsnlen(pchText, 0x7FFFFFFFu, &slen)) return E_POINTER;
        ucch = (ULONG)slen;
    } else {
        ucch = (ULONG)cch;
        size_t bytes = 0;
        if (ucch > 0 && (!pchText || __builtin_mul_overflow((size_t)ucch, sizeof(WCHAR), &bytes) || !tt_mem_readable(pchText, bytes)))
            return E_INVALIDARG;
    }
    if (ucch > (ULONG)INT32_MAX) return E_INVALIDARG;
    LONG ne = 0;
    if (__builtin_add_overflow(start_, (LONG)ucch, &ne)) return E_INVALIDARG;
    ComBox<ITextStoreACP_> acp = ctx_ ? ctx_->retain_text_store() : ComBox<ITextStoreACP_>{};
    if (!acp) {
        end_ = ne;
        return S_OK;
    }
    if (!ctx_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
    if (!tt_probe_com_slots(acp.get(), {11}, true)) return E_FAIL;
    auto *ah = acp.detach();
    tt::SelfPin<RangeImpl> self_pin(this);
    TS_TEXTCHANGE_ tc{ start_, end_, ne };
    HRESULT hr = E_FAIL;
    {
        tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
        {
            tt::AppCall app;
            hr = ah->ptr->SetText(dwFlags & 1u /* TS_ST_CORRECTION */, start_, end_, pchText, ucch, &tc);
        }
        acp_guard.end();
    }
    unref_com_holder<ITextStoreACP_>(ah);
    if (hr >= 0) end_ = tc.acpNewEnd >= start_ ? tc.acpNewEnd : start_;
    return hr;
}

static LONG clamp_shift(LONG cur, LONG req, bool has_end, LONG doc_end, const void *pHalt)
{
    int64_t target = (int64_t)cur + (int64_t)req;
    if (target < 0) target = 0;
    if (has_end && target > doc_end) target = doc_end;
    if (target > INT32_MAX) target = INT32_MAX;
    if (pHalt) {
        struct TF_HALTCOND_ { ITfRange_ *pHaltRange; int aHaltPos; DWORD dwFlags; };
        TF_HALTCOND_ hc{};
        if (tt_peek_copy(&hc, pHalt, sizeof hc) && hc.pHaltRange) {
            LONG hs = 0, he = 0;
            if (range_bounds_of(hc.pHaltRange, &hs, &he)) {
                LONG hpos = (hc.aHaltPos == 0) ? hs : he;
                if (req > 0 && cur <= hpos && target > hpos) target = hpos;
                else if (req < 0 && cur >= hpos && target < hpos) target = hpos;
            }
        }
    }
    return (LONG)target;
}

static HRESULT range_shift_acp(ContextImpl *ctx, TfEditCookie ec, LONG cur, LONG cchReq, const void *pHalt,
                               LONG *out_pos, LONG *out_shifted)
{
    *out_pos = cur;
    *out_shifted = 0;

    bool has_halt = false;
    LONG halt_pos = 0;
    DWORD halt_flags = 0;
    if (pHalt) {
        struct TF_HALTCOND_ { ITfRange_ *pHaltRange; int aHaltPos; DWORD dwFlags; };
        TF_HALTCOND_ hc{};
        if (tt_peek_copy(&hc, pHalt, sizeof hc)) {
            halt_flags = hc.dwFlags;
            if (hc.pHaltRange) {
                LONG hs = 0, he = 0;
                if (range_bounds_of(hc.pHaltRange, &hs, &he)) {
                    halt_pos = (hc.aHaltPos == 0) ? hs : he;
                    has_halt = true;
                }
            }
        }
    }

    ComBox<ITextStoreACP_> acp = ctx ? ctx->retain_text_store() : ComBox<ITextStoreACP_>{};
    if (acp && !ctx->is_valid_cookie(ec)) return TF_E_NOLOCK_;
    if (cchReq == 0) return S_OK;
    if (!acp) {
        LONG next = clamp_shift(cur, cchReq, false, 0, pHalt);
        *out_pos = next;
        *out_shifted = next - cur;
        return S_OK;
    }
    if (!tt_probe_com_slots(acp.get(), {10}, true)) return E_FAIL;

    auto *ah = acp.detach();
    tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);

    if (cchReq > 0) {
        LONG doc_end = 0;
        bool has_end = false;
        if (tt_probe_com_slots(ah->ptr, {23}, true)) {
            HRESULT ehr = E_FAIL;
            { tt::AppCall app; ehr = ah->ptr->GetEndACP(&doc_end); }
            if (ehr >= 0 && doc_end >= 0) has_end = true;
        }
        LONG limit = has_end ? doc_end : INT32_MAX;
        if (has_halt && cur <= halt_pos && halt_pos < limit) limit = halt_pos;
        LONG pos = cur;
        LONG moved = 0;
        while (moved < cchReq && pos < limit) {
            TS_RUNINFO_ runs[32]{};
            ULONG plain_ret = 0, run_ret = 0;
            LONG next_acp = pos;
            HRESULT hr = E_FAIL;
            {
                tt::AppCall app;
                hr = ah->ptr->GetText(pos, limit, nullptr, 0, &plain_ret, runs, 32, &run_ret, &next_acp);
            }
            if (hr < 0 || run_ret == 0) break;
            if (run_ret > 32) run_ret = 32;
            LONG start_pos = pos;
            bool halted = false;
            for (ULONG i = 0; i < run_ret && moved < cchReq && pos < limit; i++) {
                ULONG cnt = runs[i].uCount;
                if (cnt == 0) continue;
                LONG avail = limit - pos;
                LONG span = (cnt > (ULONG)avail) ? avail : (LONG)cnt;
                if (runs[i].type == 1u /* TS_RT_HIDDEN */) {
                    pos += span;
                } else if (runs[i].type == 2u /* TS_RT_OPAQUE */) {
                    if (halt_flags & 1u /* TF_HF_OBJECT */) { halted = true; break; }
                    LONG take = std::min(span, cchReq - moved);
                    pos += take;
                    moved += take;
                } else {
                    LONG take = std::min(span, cchReq - moved);
                    pos += take;
                    moved += take;
                }
            }
            if (halted || pos <= start_pos) break;
        }
        *out_pos = moved > 0 ? pos : cur;
        *out_shifted = moved;
    } else {
        LONG limit = 0;
        if (has_halt && cur >= halt_pos && halt_pos > limit) limit = halt_pos;
        struct Seg { LONG start; LONG len; DWORD type; };
        auto *segs = new (std::nothrow) std::vector<Seg>();
        if (!segs) {
            acp_guard.end();
            unref_com_holder<ITextStoreACP_>(ah);
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo segs_guard(segs, [](void *p) { delete static_cast<std::vector<Seg> *>(p); });
        LONG scan = limit;
        while (scan < cur) {
            TS_RUNINFO_ runs[32]{};
            ULONG plain_ret = 0, run_ret = 0;
            LONG next_acp = scan;
            HRESULT hr = E_FAIL;
            {
                tt::AppCall app;
                hr = ah->ptr->GetText(scan, cur, nullptr, 0, &plain_ret, runs, 32, &run_ret, &next_acp);
            }
            if (hr < 0 || run_ret == 0) break;
            if (run_ret > 32) run_ret = 32;
            LONG prev_scan = scan;
            for (ULONG i = 0; i < run_ret && scan < cur; i++) {
                ULONG cnt = runs[i].uCount;
                if (cnt == 0) continue;
                LONG avail = cur - scan;
                LONG span = (cnt > (ULONG)avail) ? avail : (LONG)cnt;
                segs->push_back({ scan, span, runs[i].type });
                scan += span;
            }
            if (scan <= prev_scan) break;
        }
        LONG want = (cchReq == INT32_MIN) ? INT32_MAX : -cchReq;
        LONG pos = cur;
        LONG moved_back = 0;
        for (size_t idx = segs->size(); idx > 0 && moved_back < want; --idx) {
            const Seg &sg = (*segs)[idx - 1];
            if (sg.start + sg.len != pos) break;
            if (sg.type == 1u /* TS_RT_HIDDEN */) {
                pos = sg.start;
            } else if (sg.type == 2u /* TS_RT_OPAQUE */) {
                if (halt_flags & 1u /* TF_HF_OBJECT */) break;
                LONG take = std::min(sg.len, want - moved_back);
                pos -= take;
                moved_back += take;
            } else {
                LONG take = std::min(sg.len, want - moved_back);
                pos -= take;
                moved_back += take;
            }
        }
        segs_guard.end();
        delete segs;
        *out_pos = moved_back > 0 ? pos : cur;
        *out_shifted = -moved_back;
    }

    acp_guard.end();
    unref_com_holder<ITextStoreACP_>(ah);
    return S_OK;
}

HRESULT WINAPI RangeImpl::ShiftStart(TfEditCookie ec, LONG cchReq, LONG *pcch, const void *pHalt)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(LONG))) return E_INVALIDARG;
    *pcch = 0;
    tt::SelfPin<RangeImpl> self_pin(this);
    LONG ns = start_, shifted = 0;
    HRESULT hr = range_shift_acp(ctx_, ec, start_, cchReq, pHalt, &ns, &shifted);
    if (hr < 0) return hr;
    start_ = ns;
    if (end_ < start_) end_ = start_;
    return ctf_poke(pcch, shifted) ? S_OK : E_POINTER;
}

HRESULT WINAPI RangeImpl::ShiftEnd(TfEditCookie ec, LONG cchReq, LONG *pcch, const void *pHalt)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(LONG))) return E_INVALIDARG;
    *pcch = 0;
    tt::SelfPin<RangeImpl> self_pin(this);
    LONG ne = end_, shifted = 0;
    HRESULT hr = range_shift_acp(ctx_, ec, end_, cchReq, pHalt, &ne, &shifted);
    if (hr < 0) return hr;
    end_ = ne;
    if (start_ > end_) start_ = end_;
    return ctf_poke(pcch, shifted) ? S_OK : E_POINTER;
}

HRESULT WINAPI RangeImpl::ShiftStartToRange(TfEditCookie ec, ITfRange_ *pRange, int aPos)
{
    (void)ec;
    tt::SelfPin<RangeImpl> self_pin(this);
    LONG rs = 0, re = 0;
    if (!range_bounds_of(pRange, &rs, &re)) return E_INVALIDARG;
    start_ = (aPos == 0) ? rs : re;
    if (end_ < start_) end_ = start_;
    return S_OK;
}

HRESULT WINAPI RangeImpl::ShiftEndToRange(TfEditCookie ec, ITfRange_ *pRange, int aPos)
{
    (void)ec;
    tt::SelfPin<RangeImpl> self_pin(this);
    LONG rs = 0, re = 0;
    if (!range_bounds_of(pRange, &rs, &re)) return E_INVALIDARG;
    end_ = (aPos == 0) ? rs : re;
    if (start_ > end_) start_ = end_;
    return S_OK;
}

HRESULT WINAPI RangeImpl::IsEqualStart(TfEditCookie ec, ITfRange_ *pWith, int aPos, BOOL *pf)
{
    (void)ec;
    if (!pf || !tt_mem_writable(pf, sizeof(BOOL))) return E_INVALIDARG;
    tt::SelfPin<RangeImpl> self_pin(this);
    LONG rs = 0, re = 0;
    if (!range_bounds_of(pWith, &rs, &re)) return E_INVALIDARG;
    BOOL eq = (start_ == ((aPos == 0) ? rs : re)) ? TRUE : FALSE;
    return ctf_poke(pf, eq) ? S_OK : E_POINTER;
}

HRESULT WINAPI RangeImpl::IsEqualEnd(TfEditCookie ec, ITfRange_ *pWith, int aPos, BOOL *pf)
{
    (void)ec;
    if (!pf || !tt_mem_writable(pf, sizeof(BOOL))) return E_INVALIDARG;
    tt::SelfPin<RangeImpl> self_pin(this);
    LONG rs = 0, re = 0;
    if (!range_bounds_of(pWith, &rs, &re)) return E_INVALIDARG;
    BOOL eq = (end_ == ((aPos == 0) ? rs : re)) ? TRUE : FALSE;
    return ctf_poke(pf, eq) ? S_OK : E_POINTER;
}

HRESULT WINAPI RangeImpl::CompareStart(TfEditCookie ec, ITfRange_ *pWith, int aPos, LONG *pl)
{
    (void)ec;
    if (!pl || !tt_mem_writable(pl, sizeof(LONG))) return E_INVALIDARG;
    tt::SelfPin<RangeImpl> self_pin(this);
    LONG rs = 0, re = 0;
    if (!range_bounds_of(pWith, &rs, &re)) return E_INVALIDARG;
    LONG other = (aPos == 0) ? rs : re;
    LONG cmp = (start_ < other) ? -1 : (start_ > other) ? 1 : 0;
    return ctf_poke(pl, cmp) ? S_OK : E_POINTER;
}

HRESULT WINAPI RangeImpl::CompareEnd(TfEditCookie ec, ITfRange_ *pWith, int aPos, LONG *pl)
{
    (void)ec;
    if (!pl || !tt_mem_writable(pl, sizeof(LONG))) return E_INVALIDARG;
    tt::SelfPin<RangeImpl> self_pin(this);
    LONG rs = 0, re = 0;
    if (!range_bounds_of(pWith, &rs, &re)) return E_INVALIDARG;
    LONG other = (aPos == 0) ? rs : re;
    LONG cmp = (end_ < other) ? -1 : (end_ > other) ? 1 : 0;
    return ctf_poke(pl, cmp) ? S_OK : E_POINTER;
}

HRESULT WINAPI RangeImpl::GetFormattedText(TfEditCookie ec, void **pp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
    *pp = nullptr;
    if (!ctx_ || !ctx_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
    ComBox<ITextStoreACP_> acp = ctx_->retain_text_store();
    if (!acp || !tt_probe_com_iface(acp.get(), 13, true)) return TF_E_NOOBJECT_;
    auto *ah = acp.detach();
    HRESULT hr = E_FAIL;
    {
        tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
        {
            tt::AppCall app;
            hr = ah->ptr->GetFormattedText(start_, end_, pp);
        }
        acp_guard.end();
    }
    unref_com_holder<ITextStoreACP_>(ah);
    return hr;
}
HRESULT WINAPI RangeImpl::GetEmbedded(TfEditCookie ec, const GUID &rguidService, const GUID &riid, IUnknown **pp)
{
    if (!pp || !tt_mem_writable(pp, sizeof(void *))) return E_INVALIDARG;
    *pp = nullptr;
    GUID svc{}, iid{};
    if (!SinkTable::read_refguid(rguidService, &svc) || !SinkTable::read_refguid(riid, &iid)) return E_INVALIDARG;
    if (!ctx_ || !ctx_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
    ComBox<ITextStoreACP_> acp = ctx_->retain_text_store();
    if (!acp || !tt_probe_com_iface(acp.get(), 14, true)) return TF_E_NOOBJECT_;
    auto *ah = acp.detach();
    HRESULT hr = E_FAIL;
    {
        tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
        {
            tt::AppCall app;
            hr = ah->ptr->GetEmbedded(start_, svc, iid, pp);
        }
        acp_guard.end();
    }
    unref_com_holder<ITextStoreACP_>(ah);
    return hr;
}
HRESULT WINAPI RangeImpl::InsertEmbedded(TfEditCookie ec, DWORD dwFlags, void *pDataObject)
{
    if (!ctx_ || !ctx_->is_valid_cookie(ec)) return TF_E_NOLOCK_;
    if (!pDataObject || !tt_probe_com_iface(pDataObject, 3, true)) return E_INVALIDARG;
    ComBox<ITextStoreACP_> acp = ctx_->retain_text_store();
    if (!acp || !tt_probe_com_iface(acp.get(), 16, true)) return E_FAIL;
    auto *ah = acp.detach();
    tt::SelfPin<RangeImpl> self_pin(this);
    TS_TEXTCHANGE_ tc{};
    HRESULT hr = E_FAIL;
    {
        tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
        {
            tt::AppCall app;
            hr = ah->ptr->InsertEmbedded(dwFlags, start_, end_, pDataObject, &tc);
        }
        acp_guard.end();
    }
    unref_com_holder<ITextStoreACP_>(ah);
    if (hr >= 0) end_ = tc.acpNewEnd;
    return hr;
}
HRESULT WINAPI RangeImpl::GetContext(ITfContext_ **ppContext)
{
    if (!ppContext || !tt_mem_writable(ppContext, sizeof(void *))) return E_INVALIDARG;
    *ppContext = nullptr;
    if (!ctx_) return E_FAIL;
    ctx_->AddRef();
    *ppContext = ctx_;
    return S_OK;
}

ContextImpl *AcpSinkImpl::lock_ctx()
{
    pthread_mutex_lock(&lock_);
    ContextImpl *c = (ctx_ && ctx_->try_addref()) ? ctx_ : nullptr;
    pthread_mutex_unlock(&lock_);
    return c;
}
HRESULT WINAPI AcpSinkImpl::ServicesTearOff::Serialize(
    ITfProperty_ *pProp, ITfRange_ *pRange, TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream)
{
    ContextImpl *c = o_->lock_ctx();
    tt::UnwindUndo ctx_guard(c, [](void *p) { if (p) static_cast<ContextImpl *>(p)->Release(); });
    HRESULT hr = context_serialize_property(c, pProp, pRange, pHdr, pStream);
    ctx_guard.end();
    if (c) c->Release();
    return hr;
}
HRESULT WINAPI AcpSinkImpl::ServicesTearOff::Unserialize(
    ITfProperty_ *pProp, const TF_PERSISTENT_PROPERTY_HEADER_ACP_ *pHdr, void *pStream, ITfPersistentPropertyLoaderACP_ *pLoader)
{
    ContextImpl *c = o_->lock_ctx();
    tt::UnwindUndo ctx_guard(c, [](void *p) { if (p) static_cast<ContextImpl *>(p)->Release(); });
    HRESULT hr = context_unserialize_property(c, pProp, pHdr, pStream, pLoader);
    ctx_guard.end();
    if (c) c->Release();
    return hr;
}
HRESULT WINAPI AcpSinkImpl::ServicesTearOff::CreateRange(LONG acpStart, LONG acpEnd, ITfRangeACP_ **ppRange)
{
    if (!ppRange || !tt_mem_writable(ppRange, sizeof(void *))) return E_INVALIDARG;
    *ppRange = nullptr;
    ContextImpl *c = o_->lock_ctx();
    if (!c) return E_FAIL;
    auto *r = new (std::nothrow) RangeImpl(c, acpStart, acpEnd);
    c->Release();
    if (!r) return E_OUTOFMEMORY;
    *ppRange = r;
    return S_OK;
}
HRESULT WINAPI AcpSinkImpl::OnSelectionChange()
{
    ContextImpl *c = lock_ctx();
    if (!c) return S_OK;
    tt::UnwindUndo ctx_guard(c, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
    c->on_selection_or_layout_change();
    ctx_guard.end();
    c->Release();
    return S_OK;
}
HRESULT WINAPI AcpSinkImpl::OnLayoutChange(DWORD, DWORD)
{
    ContextImpl *c = lock_ctx();
    if (!c) return S_OK;
    tt::UnwindUndo ctx_guard(c, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
    c->on_selection_or_layout_change();
    ctx_guard.end();
    c->Release();
    return S_OK;
}
HRESULT WINAPI AcpSinkImpl::OnStatusChange(DWORD dwFlags)
{
    ContextImpl *c = lock_ctx();
    if (!c) return S_OK;
    tt::UnwindUndo ctx_guard(c, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
    HRESULT hr = c->on_status_change(dwFlags);
    ctx_guard.end();
    c->Release();
    return hr;
}
HRESULT WINAPI AcpSinkImpl::OnLockGranted(DWORD dwLockFlags)
{
    ContextImpl *c = lock_ctx();
    if (!c) return S_OK;
    tt::UnwindUndo ctx_guard(c, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
    HRESULT hr = c->on_lock_granted(dwLockFlags);
    ctx_guard.end();
    c->Release();
    return hr;
}

void ContextImpl::clear_dm()
{
    pthread_mutex_lock(&g_dm_ctx_lock);
    if (dm_) {
        dm_->unregister_ctx_locked(this);
        dm_ = nullptr;
    }
    pthread_mutex_unlock(&g_dm_ctx_lock);
}

HRESULT WINAPI ContextImpl::GetDocumentMgr(ITfDocumentMgr_ **ppDm)
{
    if (!ppDm || !tt_mem_writable(ppDm, sizeof(void *))) return E_INVALIDARG;
    DocumentMgrImpl *d = nullptr;
    pthread_mutex_lock(&g_dm_ctx_lock);
    if (dm_ && dm_->try_addref()) d = dm_;
    pthread_mutex_unlock(&g_dm_ctx_lock);
    *ppDm = d;
    return d ? S_OK : S_FALSE;
}

ULONG WINAPI DocumentMgrImpl::Release()
{
    LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
    if (r == 0) TT_COM_COLD(destroy(this));
    return (ULONG)r;
}

ThreadMgrImpl *DocumentMgrImpl::lock_tm()
{
    ThreadMgrImpl *tm = nullptr;
    pthread_mutex_lock(&g_dm_ctx_lock);
    if (tm_ && tm_->try_addref()) tm = tm_;
    pthread_mutex_unlock(&g_dm_ctx_lock);
    return tm;
}

DocumentMgrImpl::DocumentMgrImpl(ThreadMgrImpl *tm)
    : tm_(tm),
      comp_mgr_(new (std::nothrow) CompartmentMgrImpl(false)),
      source_tearoff_(this, &sinks_),
      comp_tearoff_(this, comp_mgr_)
{
    obj_inc();
    if (tm_) {
        pthread_mutex_lock(&g_dm_ctx_lock);
        tm_->add_doc_locked(this);
        pthread_mutex_unlock(&g_dm_ctx_lock);
    }
    constexpr size_t ctx_probe = sizeof(ContextImpl) + 2u * (512u + 32u * sizeof(void *));
    if (ContextImpl *ic = tt::try_alloc_probe(ctx_probe) ? new (std::nothrow) ContextImpl(0, this) : nullptr)
        initial_ctx_ = adopt_com(static_cast<ITfContext_ *>(ic));
}

DocumentMgrImpl::~DocumentMgrImpl()
{
    for (int i = 0; i < 2; i++) (void)stack_[i].detach();
    (void)initial_ctx_.detach();
    sinks_.detach_all_no_release();
    pthread_mutex_destroy(&lock_);
    obj_dec();
}

[[gnu::noinline, gnu::cold]] void DocumentMgrImpl::destroy(void *p)
{
    auto *self = static_cast<DocumentMgrImpl *>(p);
    if (!self || tt_unwind_ending) return;
    pthread_mutex_lock(&g_dm_ctx_lock);
    for (ContextImpl *c : self->owned_ctxs_) c->clear_dm_locked();
    self->owned_ctxs_.clear();
    if (self->tm_) {
        self->tm_->remove_doc_locked(self);
        self->tm_ = nullptr;
    }
    pthread_mutex_unlock(&g_dm_ctx_lock);
    tt::UnwindUndo retry(self, destroy);
    for (int i = 0; i < 2; i++) {
        if (auto *ch = self->stack_[i].detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            ch->release();
        }
    }
    if (auto *ih = self->initial_ctx_.detach()) {
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        ih->release();
    }
    ComBox<IUnknown> s;
    while (self->sinks_.pop_one(s)) {
        auto *sh = s.detach();
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (sh) sh->release();
    }
    if (CompartmentMgrImpl *cm = self->comp_mgr_) {
        self->comp_mgr_ = nullptr;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        cm->Release();
    }
    retry.end();
    delete self;
}

HRESULT WINAPI DocumentMgrImpl::Push(ITfContext_ *pic)
{
    if (!pic || !tt_probe_com_iface(pic, 3, true)) return E_INVALIDARG;
    tt::SelfPin<DocumentMgrImpl> self_pin(this);
    void *q = nullptr;
    HRESULT qhr = ctf_qi_local(pic, IID_ITfContext_, &q);
    if (qhr != S_OK || !q || !tt_probe_com_iface(q, 3, true)) return E_INVALIDARG;
    ComBox<ITfContext_> box = adopt_com((ITfContext_ *)q);
    if (!box) return E_OUTOFMEMORY;

    bool was_empty = false;
    bool was_initialized = false;
    pthread_mutex_lock(&lock_);
    if (stack_[1] != nullptr) {
        pthread_mutex_unlock(&lock_);
        return TF_E_STACKFULL_;
    }
    was_empty = (stack_[0] == nullptr);
    was_initialized = initialized_;
    initialized_ = true;
    stack_[1] = std::move(stack_[0]);
    stack_[0] = box; /* local `box` keeps ctx alive across post-unlock notifications */
    pthread_mutex_unlock(&lock_);

    auto *bh = box.detach();
    tt::UnwindUndo box_guard(bh, unref_com_holder<ITfContext_>);
    if (ContextImpl *ci = find_owned_ctx(bh->ptr)) {
        HRESULT ahr = ci->advise_text_store();
        if (ahr < 0) {
            pthread_mutex_lock(&lock_);
            if (stack_[0] && stack_[0].get() == bh->ptr) {
                stack_[0] = std::move(stack_[1]);
                if (!stack_[0]) initialized_ = was_initialized;
            } else if (stack_[1] && stack_[1].get() == bh->ptr) {
                stack_[1].reset();
            }
            pthread_mutex_unlock(&lock_);
            box_guard.end();
            unref_com_holder<ITfContext_>(bh);
            return ahr;
        }
    }

    if (ThreadMgrImpl *tm = lock_tm()) {
        tt::UnwindUndo tm_guard(tm, [](void *p) { static_cast<ThreadMgrImpl *>(p)->Release(); });
        if (was_empty) tm->notify_init_dm(this);
        tm->notify_push_ctx(bh->ptr);
        bool is_focused = (tm->current_focus_raw() == static_cast<ITfDocumentMgr_ *>(this));
        tm_guard.end();
        tm->Release();
        if (is_focused) ThreadMgrImpl::sync_imm_for_current_focus();
    }
    box_guard.end();
    unref_com_holder<ITfContext_>(bh);
    return S_OK;
}

HRESULT WINAPI DocumentMgrImpl::Pop(DWORD dwFlags)
{
    if (dwFlags != 0 && dwFlags != TF_POPF_ALL_) return E_INVALIDARG;
    tt::SelfPin<DocumentMgrImpl> self_pin(this);

    if (dwFlags == TF_POPF_ALL_) {
        bool had_any = false;
        ThreadMgrImpl *tm = lock_tm();
        tt::UnwindUndo tm_guard(tm, [](void *p) { if (p) static_cast<ThreadMgrImpl *>(p)->Release(); });
        /* Stack depth is at most 2; cap iterations to prevent re-entrant Push() from looping forever */
        for (int iter = 0; iter < 4; ++iter) {
            ComBox<ITfContext_> top;
            pthread_mutex_lock(&lock_);
            top = stack_[0];
            pthread_mutex_unlock(&lock_);
            if (!top) break;
            had_any = true;
            auto *th = top.detach();
            {
                tt::UnwindUndo top_guard(th, unref_com_holder<ITfContext_>);
                if (ContextImpl *ci = find_owned_ctx(th->ptr)) ci->cancel_wayland_composition();
                if (tm) tm->notify_pop_ctx(th->ptr);
                ComBox<ITfContext_> popped;
                pthread_mutex_lock(&lock_);
                if (stack_[0] && stack_[0].get() == th->ptr) {
                    popped = std::move(stack_[0]);
                    stack_[0] = std::move(stack_[1]);
                }
                pthread_mutex_unlock(&lock_);
                if (!popped) {
                    top_guard.end();
                    unref_com_holder<ITfContext_>(th);
                    break;
                }
                auto *ph = popped.detach();
                {
                    tt::UnwindUndo pop_guard(ph, unref_com_holder<ITfContext_>);
                    if (ContextImpl *ci = find_owned_ctx(ph->ptr)) {
                        ci->clear_dm();
                        ci->unadvise_text_store();
                    }
                    pop_guard.end();
                }
                unref_com_holder<ITfContext_>(ph);
                top_guard.end();
            }
            unref_com_holder<ITfContext_>(th);
        }
        if (!had_any) {
            tm_guard.end();
            if (tm) tm->Release();
            return E_FAIL;
        }
        pthread_mutex_lock(&lock_);
        bool now_empty = (stack_[0] == nullptr && stack_[1] == nullptr);
        pthread_mutex_unlock(&lock_);
        if (now_empty && tm) tm->notify_uninit_dm(this);
        bool is_focused = tm && (tm->current_focus_raw() == static_cast<ITfDocumentMgr_ *>(this));
        tm_guard.end();
        if (tm) tm->Release();
        if (is_focused) ThreadMgrImpl::sync_imm_for_current_focus();
        return S_OK;
    }

    ComBox<ITfContext_> top;
    pthread_mutex_lock(&lock_);
    if (stack_[1] == nullptr) {
        pthread_mutex_unlock(&lock_);
        return E_FAIL;
    }
    top = stack_[0];
    pthread_mutex_unlock(&lock_);

    auto *th = top.detach();
    bool is_focused = false;
    {
        tt::UnwindUndo top_guard(th, unref_com_holder<ITfContext_>);
        if (ContextImpl *ci = find_owned_ctx(th->ptr)) ci->cancel_wayland_composition();
        /* Fire OnPopContext while context is still on top and GetDocumentMgr still returns this */
        if (ThreadMgrImpl *tm = lock_tm()) {
            tt::UnwindUndo tm_guard(tm, [](void *p) { static_cast<ThreadMgrImpl *>(p)->Release(); });
            tm->notify_pop_ctx(th->ptr);
            is_focused = (tm->current_focus_raw() == static_cast<ITfDocumentMgr_ *>(this));
            tm_guard.end();
            tm->Release();
        }

        ComBox<ITfContext_> popped;
        pthread_mutex_lock(&lock_);
        if (stack_[0] && stack_[0].get() == th->ptr) {
            popped = std::move(stack_[0]);
            stack_[0] = std::move(stack_[1]);
        }
        pthread_mutex_unlock(&lock_);

        if (popped) {
            auto *ph = popped.detach();
            {
                tt::UnwindUndo pop_guard(ph, unref_com_holder<ITfContext_>);
                if (ContextImpl *ci = find_owned_ctx(ph->ptr)) {
                    ci->clear_dm();
                    ci->unadvise_text_store();
                }
                pop_guard.end();
            }
            unref_com_holder<ITfContext_>(ph);
        }
        top_guard.end();
    }
    unref_com_holder<ITfContext_>(th);
    if (is_focused) ThreadMgrImpl::sync_imm_for_current_focus();
    return S_OK;
}

/* ================================================================== Wayland text-input-v3 <-> TSF Bridge */

static void release_composition(CompositionImpl *c)
{
    if (c) c->Release();
}

bool ContextImpl::notify_owner_start_comp(CompositionImpl *comp, BOOL *pfOk)
{
    if (pfOk) *pfOk = TRUE;
    ComBox<ITfContextOwnerCompositionSink_> ocs = retain_owner_comp_sink();
    if (!ocs || !tt_probe_com_iface(ocs.get(), 6, true)) return true;
    BOOL *ok_buf = (BOOL *)tt_heap_alloc(sizeof(BOOL), true);
    if (!ok_buf) return false;
    *ok_buf = TRUE;
    tt::UnwindUndo ok_guard(ok_buf, tt_heap_free);
    auto *oh = ocs.detach();
    HRESULT hr = S_OK;
    {
        tt::UnwindUndo ocs_guard(oh, unref_com_holder<ITfContextOwnerCompositionSink_>);
        {
            tt::AppCall app;
            hr = oh->ptr->OnStartComposition(comp->view_iface(), ok_buf);
        }
        ocs_guard.end();
    }
    unref_com_holder<ITfContextOwnerCompositionSink_>(oh);
    BOOL ok = *ok_buf;
    ok_guard.end();
    tt_heap_free(ok_buf);
    if (pfOk) *pfOk = ok;
    return hr >= 0 && ok != FALSE;
}

void ContextImpl::notify_owner_update_comp(CompositionImpl *comp, LONG s, LONG e)
{
    ComBox<ITfContextOwnerCompositionSink_> ocs = retain_owner_comp_sink();
    if (!ocs || !tt_probe_com_iface(ocs.get(), 6, true)) return;
    auto *rng = new (std::nothrow) RangeImpl(this, s, e);
    if (!rng) return;
    tt::UnwindUndo r_guard(rng, [](void *p) { static_cast<RangeImpl *>(p)->Release(); });
    auto *oh = ocs.detach();
    {
        tt::UnwindUndo ocs_guard(oh, unref_com_holder<ITfContextOwnerCompositionSink_>);
        {
            tt::AppCall app;
            oh->ptr->OnUpdateComposition(comp->view_iface(), rng);
        }
        ocs_guard.end();
    }
    unref_com_holder<ITfContextOwnerCompositionSink_>(oh);
    r_guard.end();
    rng->Release();
}

void ContextImpl::notify_owner_end_comp(CompositionImpl *comp)
{
    ComBox<ITfContextOwnerCompositionSink_> ocs = retain_owner_comp_sink();
    if (!ocs || !tt_probe_com_iface(ocs.get(), 6, true)) return;
    auto *oh = ocs.detach();
    {
        tt::UnwindUndo ocs_guard(oh, unref_com_holder<ITfContextOwnerCompositionSink_>);
        {
            tt::AppCall app;
            oh->ptr->OnEndComposition(comp->view_iface());
        }
        ocs_guard.end();
    }
    unref_com_holder<ITfContextOwnerCompositionSink_>(oh);
}

/* Guest-buffer-safe ITextStoreACP helpers (called only inside an active lock session). */
static bool acp_get_selection(ITextStoreACP_ *acp, LONG *out_s, LONG *out_e)
{
    *out_s = 0; *out_e = 0;
    struct SelStage { ULONG fetched; TS_SELECTION_ACP_ sel; LONG end_acp; };
    auto *st = (SelStage *)tt_heap_alloc(sizeof(SelStage), true);
    if (!st) return false;
    tt::UnwindUndo st_guard(st, tt_heap_free);
    HRESULT hr = E_FAIL;
    if (tt_probe_com_iface(acp, 9, true)) {
        tt::AppCall app;
        hr = acp->GetSelection(0xFFFFFFFFu /* TF_DEFAULT_SELECTION */, 1, &st->sel, &st->fetched);
    }
    if (hr >= 0 && st->fetched >= 1 && st->sel.acpStart >= 0 && st->sel.acpEnd >= st->sel.acpStart) {
        *out_s = st->sel.acpStart;
        *out_e = st->sel.acpEnd;
        st_guard.end();
        tt_heap_free(st);
        return true;
    }
    if (tt_probe_com_iface(acp, 24, true)) {
        tt::AppCall app;
        if (acp->GetEndACP(&st->end_acp) >= 0 && st->end_acp >= 0) {
            *out_s = *out_e = st->end_acp;
        }
    }
    st_guard.end();
    tt_heap_free(st);
    return true;
}

static void acp_set_selection(ITextStoreACP_ *acp, LONG s, LONG e)
{
    if (!tt_probe_com_iface(acp, 10, true)) return;
    auto *sel = (TS_SELECTION_ACP_ *)tt_heap_alloc(sizeof(TS_SELECTION_ACP_), true);
    if (!sel) return;
    sel->acpStart = s;
    sel->acpEnd = e >= s ? e : s;
    sel->style.ase = 1 /* TS_AE_END */;
    sel->style.fInterimChar = FALSE;
    tt::UnwindUndo sel_guard(sel, tt_heap_free);
    {
        tt::AppCall app;
        acp->SetSelection(1, sel);
    }
    sel_guard.end();
    tt_heap_free(sel);
}

static bool acp_get_text_slice(ITextStoreACP_ *acp, LONG s, LONG e, ULONG max_cch, std::u16string *out)
{
    out->clear();
    if (!max_cch || !tt_probe_com_iface(acp, 11, true)) return false;
    size_t wbytes = 0, total = 0;
    struct GetTxtHdr { ULONG ret; LONG next; };
    if (!tt::checked_mul((size_t)max_cch + 1u, sizeof(WCHAR), &wbytes) ||
        !tt::checked_add(sizeof(GetTxtHdr), wbytes, &total))
        return false;
    auto *raw = (uint8_t *)tt_heap_alloc(total, true);
    if (!raw) return false;
    tt::UnwindUndo g_guard(raw, tt_heap_free);
    auto *hdr = (GetTxtHdr *)raw;
    auto *wbuf = (WCHAR *)(raw + sizeof(GetTxtHdr));
    HRESULT hr = E_FAIL;
    {
        tt::AppCall app;
        hr = acp->GetText(s, e, wbuf, max_cch, &hdr->ret, nullptr, 0, nullptr, &hdr->next);
    }
    bool ok = (hr >= 0);
    if (ok) {
        ULONG n = hdr->ret <= max_cch ? hdr->ret : max_cch;
        out->assign((const char16_t *)wbuf, (size_t)n);
    }
    g_guard.end();
    tt_heap_free(raw);
    return ok;
}

static bool acp_set_text(ITextStoreACP_ *acp, LONG s, LONG e, const std::u16string &text, LONG *new_end)
{
    *new_end = e;
    if (!tt_probe_com_iface(acp, 12, true)) return false;
    size_t wbytes = 0, total = 0;
    if (!tt::checked_mul(text.size() + 1u, sizeof(WCHAR), &wbytes) ||
        !tt::checked_add(sizeof(TS_TEXTCHANGE_), wbytes, &total))
        return false;
    auto *raw = (uint8_t *)tt_heap_alloc(total, true);
    if (!raw) return false;
    tt::UnwindUndo g_guard(raw, tt_heap_free);
    auto *tc = (TS_TEXTCHANGE_ *)raw;
    tc->acpStart = s;
    tc->acpOldEnd = e;
    tc->acpNewEnd = s + (LONG)text.size();
    auto *wbuf = (WCHAR *)(raw + sizeof(TS_TEXTCHANGE_));
    if (!text.empty()) memcpy(wbuf, text.data(), text.size() * sizeof(WCHAR));
    wbuf[text.size()] = 0;
    HRESULT hr = E_FAIL;
    {
        tt::AppCall app;
        hr = acp->SetText(0, s, e, wbuf, (ULONG)text.size(), tc);
    }
    bool ok = (hr >= 0);
    if (ok) *new_end = (tc->acpNewEnd >= s) ? tc->acpNewEnd : (s + (LONG)text.size());
    g_guard.end();
    tt_heap_free(raw);
    return ok;
}

static bool acp_insert_at_selection(ITextStoreACP_ *acp, const std::u16string &text, LONG *out_s, LONG *out_e)
{
    if (tt_probe_com_iface(acp, 17, true)) {
        struct InsHdr { LONG s, e; TS_TEXTCHANGE_ tc; };
        size_t wbytes = 0, total = 0;
        if (tt::checked_mul(text.size() + 1u, sizeof(WCHAR), &wbytes) &&
            tt::checked_add(sizeof(InsHdr), wbytes, &total)) {
            auto *raw = (uint8_t *)tt_heap_alloc(total, true);
            if (raw) {
                tt::UnwindUndo g_guard(raw, tt_heap_free);
                auto *hdr = (InsHdr *)raw;
                auto *wbuf = (WCHAR *)(raw + sizeof(InsHdr));
                if (!text.empty()) memcpy(wbuf, text.data(), text.size() * sizeof(WCHAR));
                wbuf[text.size()] = 0;
                HRESULT hr = E_FAIL;
                {
                    tt::AppCall app;
                    hr = acp->InsertTextAtSelection(0, wbuf, (ULONG)text.size(), &hdr->s, &hdr->e, &hdr->tc);
                }
                bool ok = (hr >= 0);
                if (ok) {
                    *out_s = hdr->s;
                    *out_e = hdr->e >= hdr->s ? hdr->e : (hdr->s + (LONG)text.size());
                }
                g_guard.end();
                tt_heap_free(raw);
                if (ok) return true;
            }
        }
    }
    LONG s = 0, e = 0, ne = 0;
    acp_get_selection(acp, &s, &e);
    if (!acp_set_text(acp, s, e, text, &ne)) return false;
    *out_s = s;
    *out_e = ne;
    return true;
}

static bool acp_query_cursor_rect_in_lock(ITextStoreACP_ *acp, RECT_ *out_rc)
{
    if (!acp || !out_rc) return false;
    struct RectStage { DWORD vc; RECT_ rc; BOOL clipped; };
    auto *st = (RectStage *)tt_heap_alloc(sizeof(RectStage), true);
    if (!st) return false;
    tt::UnwindUndo st_guard(st, tt_heap_free);
    DWORD vc = 0;
    if (tt_probe_com_iface(acp, 25, true)) {
        tt::AppCall app;
        if (acp->GetActiveView(&st->vc) >= 0) vc = st->vc;
    }
    LONG s = 0, e = 0;
    acp_get_selection(acp, &s, &e);
    bool got = false;
    if (tt_probe_com_iface(acp, 27, true)) {
        st->rc = {}; st->clipped = FALSE;
        HRESULT hr = E_FAIL;
        {
            tt::AppCall app;
            hr = acp->GetTextExt(vc, s, e, &st->rc, &st->clipped);
        }
        if (hr >= 0 && (st->rc.right > st->rc.left || st->rc.bottom > st->rc.top || st->rc.left != 0 || st->rc.top != 0)) {
            *out_rc = st->rc;
            got = true;
        }
    }
    if (!got && tt_probe_com_iface(acp, 28, true)) {
        st->rc = {};
        HRESULT hr = E_FAIL;
        {
            tt::AppCall app;
            hr = acp->GetScreenExt(vc, &st->rc);
        }
        if (hr >= 0 && (st->rc.right > st->rc.left || st->rc.bottom > st->rc.top)) {
            *out_rc = st->rc;
            got = true;
        }
    }
    st_guard.end();
    tt_heap_free(st);
    return got;
}

class WaylandImeEditSession final : public tt::Com<WaylandImeEditSession, ITfEditSession_> {
    LONG own_refs_ = 1;
    ContextImpl *ctx_;
    uint64_t gen_;
    bool ran_ = false;
public:
    WaylandImeEditSession(ContextImpl *ctx, uint64_t gen) : ctx_(ctx), gen_(gen)
    {
        obj_inc();
        if (ctx_) ctx_->AddRef();
    }
    ~WaylandImeEditSession() { obj_dec(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WaylandImeEditSession *>(p);
        if (!self || tt_unwind_ending) return;
        if (ContextImpl *c = self->ctx_) {
            tt::UnwindUndo retry(self, destroy);
            self->ctx_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            c->Release();
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    bool did_run() const { return ran_; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfEditSession_ });
    }
    HRESULT WINAPI DoEditSession(TfEditCookie ec) override
    {
        ran_ = true;
        return ctx_ ? ctx_->run_wayland_ime_edits(ec, gen_) : S_OK;
    }
};

class WaylandCursorReadSession final : public tt::Com<WaylandCursorReadSession, ITfEditSession_> {
    LONG own_refs_ = 1;
    ContextImpl *ctx_;
    RECT_ rc_{};
    bool ok_ = false;
public:
    explicit WaylandCursorReadSession(ContextImpl *ctx) : ctx_(ctx)
    {
        obj_inc();
        if (ctx_) ctx_->AddRef();
    }
    ~WaylandCursorReadSession() { obj_dec(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<WaylandCursorReadSession *>(p);
        if (!self || tt_unwind_ending) return;
        if (ContextImpl *c = self->ctx_) {
            tt::UnwindUndo retry(self, destroy);
            self->ctx_ = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            c->Release();
            retry.end();
        }
        delete self;
    }
    ULONG WINAPI __attribute__((no_stack_protector)) AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    bool got(RECT_ *out) const { if (!ok_) return false; *out = rc_; return true; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfEditSession_ });
    }
    HRESULT WINAPI DoEditSession(TfEditCookie) override
    {
        if (!ctx_) return S_OK;
        ComBox<ITextStoreACP_> acp = ctx_->retain_text_store();
        if (!acp) return S_OK;
        auto *ah = acp.detach();
        tt::UnwindUndo g(ah, unref_com_holder<ITextStoreACP_>);
        ok_ = acp_query_cursor_rect_in_lock(ah->ptr, &rc_);
        g.end();
        unref_com_holder<ITextStoreACP_>(ah);
        return S_OK;
    }
};

static void msctf_drain_retired_ime_pend(void) { ContextImpl::drain_retired_ime_pend(); }
TT_RETIRE_DRAIN_HOOK(g_msctf_ime_pend_drain_hook, msctf_drain_retired_ime_pend)

void ContextImpl::retire_ime_pend_token(ImePendToken *tok)
{
    if (!tok) return;
    ImePendToken *h = __atomic_load_n(&g_retired_ime_pend_, __ATOMIC_RELAXED);
    do { tok->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_ime_pend_, &h, tok, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_msctf_ime_pend_drain_hook);
}

void ContextImpl::repush_retired_ime_pend(void *p)
{
    auto *list = static_cast<ImePendToken *>(p);
    if (!list) return;
    ImePendToken *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    ImePendToken *h = __atomic_load_n(&g_retired_ime_pend_, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_ime_pend_, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_msctf_ime_pend_drain_hook);
}

void ContextImpl::drain_retired_ime_pend()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_ime_pend_, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_msctf_ime_pend_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, repush_retired_ime_pend, /*at_end=*/true);
    ImePendToken *list = nullptr;
    {
        tt::NoSuspend ns;
        list = __atomic_exchange_n(&g_retired_ime_pend_, (ImePendToken *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        ImePendToken *cur = list;
        {
            tt::NoSuspend ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}

HRESULT ContextImpl::run_wayland_ime_edits(TfEditCookie ec, uint64_t sess_gen)
{
    drain_retired_ime_pend();
    tt::SelfPin<ContextImpl> self_pin(this);
    auto *ime_tok = new (std::nothrow) ImePendToken{ this, sess_gen };
    if (!ime_tok) {
        pthread_mutex_lock(&lock_);
        if (ime_sess_pending_ && ime_sess_gen_ == sess_gen) {
            ime_queue_.clear();
            ime_clear_pending_ = false;
            ime_sess_pending_ = false;
        }
        pthread_mutex_unlock(&lock_);
        return E_OUTOFMEMORY;
    }
    tt::UnwindUndo ime_unwind(ime_tok, reset_ime_pending_at_end, /*at_end=*/true);
    auto sync_active_comp = [&]() {
        CompositionImpl *stale = nullptr;
        pthread_mutex_lock(&lock_);
        if (wl_ime_.active && (!wl_ime_.comp || wl_ime_.comp->is_ended())) {
            wl_ime_.active = false;
            stale = wl_ime_.comp;
            wl_ime_.comp = nullptr;
        }
        pthread_mutex_unlock(&lock_);
        release_composition(stale);
    };
    auto end_active_comp = [&](ITextStoreACP_ *acp, bool clear_text) {
        CompositionImpl *comp = nullptr;
        LONG cs = 0, ce = 0;
        pthread_mutex_lock(&lock_);
        if (wl_ime_.active) {
            wl_ime_.active = false;
            cs = wl_ime_.comp_start;
            ce = wl_ime_.comp_end;
            comp = wl_ime_.comp;
            wl_ime_.comp = nullptr;
        }
        pthread_mutex_unlock(&lock_);
        if (!comp) return;
        tt::UnwindUndo cg(comp, [](void *p) { static_cast<CompositionImpl *>(p)->Release(); });
        if (clear_text && ce > cs) {
            LONG ne = ce;
            if (acp_set_text(acp, cs, ce, u"", &ne)) {
                acp_set_selection(acp, ne, ne);
                comp->set_range_bounds(cs, ne);
            }
        }
        comp->EndComposition(ec);
        cg.end();
        comp->Release();
    };

    for (;;) {
        PendingImeEdit ev;
        pthread_mutex_lock(&lock_);
        flush_ime_clear_locked();
        if (ime_queue_.empty()) {
            if (ime_sess_gen_ == sess_gen) ime_sess_pending_ = false;
            ime_tok->ctx = nullptr;
            pthread_mutex_unlock(&lock_);
            break;
        }
        ev = std::move(ime_queue_.front());
        ime_queue_.pop_front();
        pthread_mutex_unlock(&lock_);

        ComBox<ITextStoreACP_> acp = retain_text_store();
        if (!acp) {
            pthread_mutex_lock(&lock_);
            ime_queue_.clear();
            ime_clear_pending_ = false;
            if (ime_sess_gen_ == sess_gen) ime_sess_pending_ = false;
            ime_tok->ctx = nullptr;
            pthread_mutex_unlock(&lock_);
            break;
        }
        auto *ah = acp.detach();
        tt::UnwindUndo acp_guard(ah, unref_com_holder<ITextStoreACP_>);
        sync_active_comp();

        if (ev.cancel_only) {
            end_active_comp(ah->ptr, true);
            acp_guard.end();
            unref_com_holder<ITextStoreACP_>(ah);
            continue;
        }

        /* 1. delete_surrounding_text (UTF-8 byte counts -> exact UTF-16 code units). */
        if (ev.del_before > 0 || ev.del_after > 0) {
            end_active_comp(ah->ptr, true);
            LONG sel_s = 0, sel_e = 0;
            acp_get_selection(ah->ptr, &sel_s, &sel_e);
            if (sel_s < 0) sel_s = 0;
            if (sel_e < sel_s) sel_e = sel_s;
            LONG del_s = sel_s, del_e = sel_e;
            if (ev.del_before > 0 && sel_s > 0) {
                uint64_t avail_b = (uint64_t)sel_s;
                LONG max_u16 = (LONG)((uint64_t)ev.del_before < avail_b ? (uint64_t)ev.del_before : avail_b);
                std::u16string before_txt;
                if (acp_get_text_slice(ah->ptr, sel_s - max_u16, sel_s, (ULONG)max_u16, &before_txt)) {
                    size_t u16_b = 0;
                    tt_utf8_bytes_before_u16(before_txt.data(), before_txt.size(), ev.del_before, &u16_b, nullptr);
                    del_s = sel_s - (LONG)(u16_b <= (size_t)sel_s ? u16_b : (size_t)sel_s);
                } else {
                    del_s = sel_s - max_u16;
                }
            }
            if (ev.del_after > 0) {
                LONG end_acp = -1;
                if (tt_probe_com_iface(ah->ptr, 24, true)) {
                    LONG *ep = (LONG *)tt_heap_alloc(sizeof(LONG), true);
                    if (ep) {
                        tt::UnwindUndo eg(ep, tt_heap_free);
                        { tt::AppCall app; if (ah->ptr->GetEndACP(ep) >= 0 && *ep >= sel_e) end_acp = *ep; }
                        eg.end(); tt_heap_free(ep);
                    }
                }
                if (end_acp > sel_e) {
                    uint64_t rem = (uint64_t)(end_acp - sel_e);
                    LONG max_u16 = (LONG)((uint64_t)ev.del_after < rem ? (uint64_t)ev.del_after : rem);
                    std::u16string after_txt;
                    if (acp_get_text_slice(ah->ptr, sel_e, sel_e + max_u16, (ULONG)max_u16, &after_txt)) {
                        size_t u16_a = 0;
                        tt_utf8_bytes_after_u16(after_txt.data(), after_txt.size(), ev.del_after, &u16_a, nullptr);
                        del_e = sel_e + (LONG)(u16_a <= (size_t)rem ? u16_a : (size_t)rem);
                    } else {
                        del_e = sel_e + max_u16;
                    }
                } else if (end_acp < 0) {
                    /* GetEndACP unavailable: stream bounded chunks without huge upfront allocation. */
                    std::u16string after_txt;
                    LONG pos = sel_e;
                    while (after_txt.size() < (size_t)ev.del_after && pos < INT32_MAX) {
                        uint64_t need = (uint64_t)ev.del_after - (uint64_t)after_txt.size();
                        uint64_t room = (uint64_t)(INT32_MAX - pos);
                        uint64_t step = need < room ? need : room;
                        ULONG chunk = (ULONG)(step < 4096u ? step : 4096u);
                        std::u16string piece;
                        if (!acp_get_text_slice(ah->ptr, pos, -1, chunk, &piece) || piece.empty()) break;
                        after_txt.append(piece);
                        pos += (LONG)piece.size();
                    }
                    if (!after_txt.empty()) {
                        size_t u16_a = 0;
                        tt_utf8_bytes_after_u16(after_txt.data(), after_txt.size(), ev.del_after, &u16_a, nullptr);
                        del_e = sel_e + (LONG)(u16_a <= (size_t)(INT32_MAX - sel_e) ? u16_a : (size_t)(INT32_MAX - sel_e));
                    }
                }
            }
            if (del_e > del_s) {
                LONG ne = del_e;
                if (acp_set_text(ah->ptr, del_s, del_e, u"", &ne))
                    acp_set_selection(ah->ptr, ne, ne);
            }
        }

        /* 2. commit_string */
        if (!ev.commit.empty()) {
            sync_active_comp();
            bool has_act = false;
            LONG cs = 0, ce = 0;
            CompositionImpl *comp_pin = nullptr;
            pthread_mutex_lock(&lock_);
            has_act = wl_ime_.active && wl_ime_.comp != nullptr && wl_ime_.comp->try_addref();
            if (has_act) {
                cs = wl_ime_.comp_start;
                ce = wl_ime_.comp_end;
                comp_pin = wl_ime_.comp;
            }
            pthread_mutex_unlock(&lock_);
            if (has_act) {
                tt::UnwindUndo cpg(comp_pin, [](void *p) { static_cast<CompositionImpl *>(p)->Release(); });
                LONG ne = ce;
                bool set_ok = acp_set_text(ah->ptr, cs, ce, ev.commit, &ne);
                if (set_ok) {
                    pthread_mutex_lock(&lock_);
                    if (wl_ime_.comp == comp_pin) wl_ime_.comp_end = ne;
                    pthread_mutex_unlock(&lock_);
                    comp_pin->set_range_bounds(cs, ne);
                    notify_owner_update_comp(comp_pin, cs, ne);
                    acp_set_selection(ah->ptr, ne, ne);
                }
                cpg.end();
                comp_pin->Release();
                if (set_ok) end_active_comp(ah->ptr, false);
            } else {
                LONG ins_s = 0, ins_e = 0;
                if (acp_insert_at_selection(ah->ptr, ev.commit, &ins_s, &ins_e))
                    acp_set_selection(ah->ptr, ins_e, ins_e);
            }
        }

        /* 3. preedit_string (start, update, or clear) */
        if (!ev.preedit.empty()) {
            sync_active_comp();
            bool has_act = false;
            LONG cs = 0, ce = 0;
            CompositionImpl *comp_pin = nullptr;
            pthread_mutex_lock(&lock_);
            has_act = wl_ime_.active && wl_ime_.comp != nullptr && wl_ime_.comp->try_addref();
            if (has_act) {
                cs = wl_ime_.comp_start;
                ce = wl_ime_.comp_end;
                comp_pin = wl_ime_.comp;
            }
            pthread_mutex_unlock(&lock_);
            if (!has_act) {
                LONG ins_s = 0, ins_e = 0;
                acp_get_selection(ah->ptr, &ins_s, &ins_e);
                auto *rng = new (std::nothrow) RangeImpl(this, ins_s, ins_e);
                ITfComposition_ *new_comp = nullptr;
                if (rng) {
                    tt::UnwindUndo rg(rng, [](void *p) { static_cast<RangeImpl *>(p)->Release(); });
                    comp_svc_tearoff_.StartComposition(ec, rng, nullptr, &new_comp);
                    rg.end();
                    rng->Release();
                }
                if (new_comp) {
                    auto *ci = static_cast<CompositionImpl *>(new_comp);
                    tt::UnwindUndo cig(ci, [](void *p) { static_cast<CompositionImpl *>(p)->Release(); });
                    LONG ne = ins_e;
                    if (acp_set_text(ah->ptr, ins_s, ins_e, ev.preedit, &ne)) {
                        ci->set_range_bounds(ins_s, ne);
                        CompositionImpl *old_c = nullptr;
                        pthread_mutex_lock(&lock_);
                        if (store_advised_ && ci->try_addref()) {
                            old_c = wl_ime_.comp;
                            wl_ime_.active = true;
                            wl_ime_.comp_start = ins_s;
                            wl_ime_.comp_end = ne;
                            wl_ime_.comp = ci;
                        }
                        pthread_mutex_unlock(&lock_);
                        release_composition(old_c);
                        notify_owner_update_comp(ci, ins_s, ne);
                        LONG plen = ne >= ins_s ? (ne - ins_s) : 0;
                        LONG cb = (ev.cbegin >= 0 && ev.cbegin <= plen) ? (ins_s + ev.cbegin) : ne;
                        LONG ce_sel = (ev.cbegin >= 0 && ev.cend >= ev.cbegin && ev.cend <= plen) ? (ins_s + ev.cend) : cb;
                        acp_set_selection(ah->ptr, cb, ce_sel);
                    } else if (has_advised_text_store()) {
                        ci->EndComposition(ec);
                    }
                    cig.end();
                    ci->Release();
                }
            } else {
                tt::UnwindUndo cpg(comp_pin, [](void *p) { static_cast<CompositionImpl *>(p)->Release(); });
                LONG ne = ce;
                if (acp_set_text(ah->ptr, cs, ce, ev.preedit, &ne)) {
                    pthread_mutex_lock(&lock_);
                    if (wl_ime_.comp == comp_pin) wl_ime_.comp_end = ne;
                    pthread_mutex_unlock(&lock_);
                    comp_pin->set_range_bounds(cs, ne);
                    notify_owner_update_comp(comp_pin, cs, ne);
                    LONG plen = ne >= cs ? (ne - cs) : 0;
                    LONG cb = (ev.cbegin >= 0 && ev.cbegin <= plen) ? (cs + ev.cbegin) : ne;
                    LONG ce_sel = (ev.cbegin >= 0 && ev.cend >= ev.cbegin && ev.cend <= plen) ? (cs + ev.cend) : cb;
                    acp_set_selection(ah->ptr, cb, ce_sel);
                }
                cpg.end();
                comp_pin->Release();
            }
        } else if (ev.commit.empty()) {
            end_active_comp(ah->ptr, true);
        }

        /* Cache cursor rect while we already hold the lock. */
        RECT_ rc{};
        if (acp_query_cursor_rect_in_lock(ah->ptr, &rc)) {
            pthread_mutex_lock(&lock_);
            cached_cursor_rc_ = rc;
            has_cached_cursor_rc_ = true;
            pthread_mutex_unlock(&lock_);
        }
        acp_guard.end();
        unref_com_holder<ITextStoreACP_>(ah);
    }
    ime_unwind.end();
    delete ime_tok;
    return S_OK;
}

bool ContextImpl::enqueue_wayland_ime_edit(PendingImeEdit ev)
{
    if (!has_advised_text_store()) return false;
    drain_retired_ime_pend();
    tt::SelfPin<ContextImpl> self_pin(this);
    bool need_req = false;
    uint64_t sess_gen = 0;
    TfClientId tid = owner_tid_;
    auto *pend_tok = new (std::nothrow) ImePendToken{ nullptr, 0 };
    if (!pend_tok) return false;
    tt::UnwindUndo pend_guard(pend_tok, reset_ime_pending_at_end, /*at_end=*/true);
    pthread_mutex_lock(&lock_);
    flush_ime_clear_locked();
    bool is_noop = ev.cancel_only ? (!wl_ime_.active && ime_queue_.empty())
                                  : (!wl_ime_.active && ime_queue_.empty() && ev.preedit.empty() &&
                                     ev.commit.empty() && ev.del_before == 0 && ev.del_after == 0);
    if (is_noop) {
        pthread_mutex_unlock(&lock_);
        pend_guard.end();
        delete pend_tok;
        return true;
    }
    if (!ctf_deque_can_push(ime_queue_)) {
        pthread_mutex_unlock(&lock_);
        pend_guard.end();
        delete pend_tok;
        return false;
    }
    ime_queue_.push_back(std::move(ev));
    if (!ime_sess_pending_) {
        ime_sess_pending_ = true;
        sess_gen = ++ime_sess_gen_;
        pend_tok->gen = sess_gen;
        pend_tok->ctx = this;
        need_req = true;
    }
    pthread_mutex_unlock(&lock_);
    if (!need_req) {
        pend_guard.end();
        delete pend_tok;
        return true;
    }

    auto *sess = new (std::nothrow) WaylandImeEditSession(this, sess_gen);
    if (!sess) {
        pthread_mutex_lock(&lock_);
        if (ime_sess_pending_ && ime_sess_gen_ == sess_gen) {
            ime_queue_.clear();
            ime_clear_pending_ = false;
            ime_sess_pending_ = false;
        }
        pend_tok->ctx = nullptr;
        pthread_mutex_unlock(&lock_);
        pend_guard.end();
        delete pend_tok;
        return true;
    }
    tt::UnwindUndo sg(sess, [](void *p) { static_cast<WaylandImeEditSession *>(p)->Release(); });
    HRESULT hr_sess = E_FAIL;
    HRESULT hr = RequestEditSession(tid, sess, 0x6u /* TF_ES_READWRITE | TF_ES_ASYNCDONTCARE */, &hr_sess);
    bool ran = sess->did_run();
    bool need_reset = (hr < 0 || (hr_sess < 0 && hr_sess != TS_S_ASYNC_)) || (hr_sess != TS_S_ASYNC_ && !ran);
    if (!need_reset) {
        pend_guard.end();
        delete pend_tok;
        pend_tok = nullptr;
    }
    sg.end();
    sess->Release();
    if (need_reset) {
        pthread_mutex_lock(&lock_);
        if (ime_sess_pending_ && ime_sess_gen_ == sess_gen) {
            ime_queue_.clear();
            ime_clear_pending_ = false;
            ime_sess_pending_ = false;
        }
        pend_tok->ctx = nullptr;
        pthread_mutex_unlock(&lock_);
        pend_guard.end();
        delete pend_tok;
    } else if (hr_sess != TS_S_ASYNC_) {
        /* Synchronous edit finished: push refreshed cursor rect to Wayland text-input-v3 off-lock. */
        ThreadMgrImpl::sync_imm_for_current_focus();
    }
    return true;
}

void ContextImpl::cancel_wayland_composition()
{
    pthread_mutex_lock(&lock_);
    flush_ime_clear_locked();
    bool active = wl_ime_.active || !ime_queue_.empty();
    pthread_mutex_unlock(&lock_);
    if (!active) return;
    PendingImeEdit ev;
    ev.cancel_only = true;
    enqueue_wayland_ime_edit(std::move(ev));
}

bool ContextImpl::query_cursor_rect(RECT *screen_rc, bool allow_edit_session)
{
    if (!screen_rc || !has_advised_text_store()) return false;
    bool use_cached = false;
    RECT_ cached{};
    bool has_cached = false;
    auto clear_flag = [](void *p) {
        if (!p) return;
        auto *c = static_cast<ContextImpl *>(p);
        tt::PlainLock lk(c->lock_);
        c->in_cursor_query_ = false;
    };
    tt::UnwindUndo q_guard((void *)nullptr, clear_flag, /*at_end=*/true);
    pthread_mutex_lock(&lock_);
    if (!allow_edit_session || in_cursor_query_ || active_cookie_ != 0) {
        use_cached = true;
        has_cached = has_cached_cursor_rc_;
        cached = cached_cursor_rc_;
    } else {
        in_cursor_query_ = true;
        q_guard.held(this);
    }
    pthread_mutex_unlock(&lock_);
    if (use_cached) {
        if (!has_cached) return false;
        screen_rc->left = cached.left; screen_rc->top = cached.top;
        screen_rc->right = cached.right; screen_rc->bottom = cached.bottom;
        return true;
    }
    bool got = false;
    RECT_ rc{};
    if (auto *sess = new (std::nothrow) WaylandCursorReadSession(this)) {
        tt::UnwindUndo sg(sess, [](void *p) { static_cast<WaylandCursorReadSession *>(p)->Release(); });
        HRESULT hr_sess = E_FAIL;
        HRESULT hr = RequestEditSession(owner_tid_, sess, 0x3u /* TF_ES_READ | TF_ES_SYNC */, &hr_sess);
        if (hr >= 0 && hr_sess >= 0 && sess->got(&rc)) {
            got = true;
            pthread_mutex_lock(&lock_);
            cached_cursor_rc_ = rc;
            has_cached_cursor_rc_ = true;
            pthread_mutex_unlock(&lock_);
        }
        sg.end();
        sess->Release();
    }
    pthread_mutex_lock(&lock_);
    in_cursor_query_ = false;
    q_guard.end();
    if (!got) {
        got = has_cached_cursor_rc_;
        rc = cached_cursor_rc_;
    }
    pthread_mutex_unlock(&lock_);
    if (!got) return false;
    screen_rc->left = rc.left; screen_rc->top = rc.top;
    screen_rc->right = rc.right; screen_rc->bottom = rc.bottom;
    return true;
}

void ContextImpl::on_selection_or_layout_change()
{
    pthread_mutex_lock(&lock_);
    bool skip = in_cursor_query_ || active_cookie_ != 0 || !store_advised_;
    pthread_mutex_unlock(&lock_);
    if (skip) return;
    ThreadMgrImpl *tm = nullptr;
    {
        tt::ScopedLock lk(g_tm_lock);
        auto it = g_thread_mgrs.find(current_tid());
        if (it != g_thread_mgrs.end() && it->second->try_addref()) tm = it->second;
    }
    if (!tm) return;
    ContextImpl *fctx = tm->get_focus_ctx_impl(nullptr);
    tm->Release();
    bool is_focused = (fctx == this);
    if (fctx) fctx->Release();
    if (is_focused) ThreadMgrImpl::sync_imm_for_current_focus();
}

/* ================================================================== InputProcessorProfiles */

struct StoredProfile {
    GUID clsid {};
    LANGID langid = 0;
    GUID guidProfile {};
    GUID catid = GUID_TFCAT_TIP_KEYBOARD_;
    std::u16string desc;
    std::u16string icon_file;
    ULONG icon_index = 0;
    HKL_ hkl_sub = nullptr;
    bool enabled = true;
    bool active = false;
    bool is_default = false;
};

static pthread_mutex_t g_ipp_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<GUID> g_registered_tips;
static std::vector<StoredProfile> g_profiles;
static LANGID g_override_lang = 0;

static void activate_tips_for_thread(ThreadMgrImpl *tm)
{
    if (!tm) return;
    auto *active = new (std::nothrow) std::vector<StoredProfile>();
    if (!active) return;
    pthread_mutex_lock(&g_ipp_lock);
    size_t act_n = 0;
    for (const auto &p : g_profiles) if (p.active && p.enabled) act_n++;
    if (act_n && !tt::try_vec_grow(*active, act_n)) {
        pthread_mutex_unlock(&g_ipp_lock);
        delete active;
        return;
    }
    for (const auto &p : g_profiles) {
        if (p.active && p.enabled) active->push_back(p);
    }
    pthread_mutex_unlock(&g_ipp_lock);
    if (active->empty()) { delete active; return; }

    typedef HRESULT (WINAPI *cci_t)(const GUID *, IUnknown *, DWORD, const GUID *, void **);
    auto cci = (cci_t)MSCTF_CACHED_BUILTIN("ole32", "CoCreateInstance");
    if (!cci) { delete active; return; }

    tt::UnwindUndo active_guard(active, [](void *p) { delete static_cast<std::vector<StoredProfile> *>(p); });
    for (const auto &p : *active) {
        if (tm->has_active_tip(p.clsid)) continue;
        void *pv = nullptr;
        HRESULT hr = E_FAIL;
        {
            tt::AppCall app;
            hr = cci(&p.clsid, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_ITfTextInputProcessor_, &pv);
        }
        if (hr != S_OK || !pv) continue;
        auto *tip = (ITfTextInputProcessor_ *)pv;
        TfClientId tip_tid = tf_register_guid_atom(p.clsid);
        HRESULT ahr = E_FAIL;
        {
            tt::UnwindUndo tip_guard(tip, [](void *x) { com_safe_release(static_cast<ITfTextInputProcessor_ *>(x)); });
            if (tt_probe_com_iface(tip, 5, true)) {
                tt::AppCall app;
                ahr = tip->Activate(tm, tip_tid);
            }
            tip_guard.end();
        }
        if (ahr >= 0) {
            ComBox<ITfTextInputProcessor_> box = adopt_com(tip);
            if (box) tm->add_active_tip(p.clsid, std::move(box));
            tm->notify_profile_activated(TF_PROFILETYPE_INPUTPROCESSOR_, p.langid, p.clsid,
                                         p.catid, p.guidProfile, p.hkl_sub, TF_IPSINK_FLAG_ACTIVE_);
        } else {
            com_safe_release(tip);
        }
    }
    active_guard.end();
    delete active;
}

static GUID lookup_tip_category(const GUID &clsid, const GUID &fallback);

class InputProcessorProfilesImpl final : public tt::Com<InputProcessorProfilesImpl, ITfInputProcessorProfiles_> {
    LONG own_refs_ = 1;
    SinkTable sinks_;
    SourceTearOff<InputProcessorProfilesImpl> source_tearoff_;

    class ProfileMgrTearOff final : public ITfInputProcessorProfileMgr_ {
        InputProcessorProfilesImpl *o_;
    public:
        explicit ProfileMgrTearOff(InputProcessorProfilesImpl *o) : o_(o) {}
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }

        HRESULT WINAPI ActivateProfile(DWORD dwProfileType, LANGID langid, const GUID &clsid,
                                       const GUID &guidProfile, HKL_ hkl, DWORD dwFlags) override
        {
            (void)hkl; (void)dwFlags;
            if (dwProfileType == TF_PROFILETYPE_KEYBOARDLAYOUT_) {
                pthread_mutex_lock(&g_ipp_lock);
                g_override_lang = langid;
                pthread_mutex_unlock(&g_ipp_lock);
                return S_OK;
            }
            return o_->ActivateLanguageProfile(clsid, langid, guidProfile);
        }
        HRESULT WINAPI DeactivateProfile(DWORD dwProfileType, LANGID langid, const GUID &clsid,
                                         const GUID &guidProfile, HKL_ hkl, DWORD dwFlags) override
        {
            (void)hkl; (void)dwFlags;
            if (dwProfileType == TF_PROFILETYPE_KEYBOARDLAYOUT_) {
                pthread_mutex_lock(&g_ipp_lock);
                if (g_override_lang == langid || langid == 0) g_override_lang = 0;
                pthread_mutex_unlock(&g_ipp_lock);
                return S_OK;
            }
            if (dwProfileType != TF_PROFILETYPE_INPUTPROCESSOR_) return E_INVALIDARG;
            GUID c{}, gp{};
            if (!SinkTable::read_refguid(clsid, &c) || !SinkTable::read_refguid(guidProfile, &gp))
                return E_INVALIDARG;
            pthread_mutex_lock(&g_ipp_lock);
            for (auto &p : g_profiles) {
                if (p.clsid == c && (langid == 0 || p.langid == langid) && p.guidProfile == gp)
                    p.active = false;
            }
            pthread_mutex_unlock(&g_ipp_lock);
            return S_OK;
        }
        HRESULT WINAPI GetProfile(DWORD dwProfileType, LANGID langid, const GUID &clsid,
                                  const GUID &guidProfile, HKL_ hkl, TF_INPUTPROCESSORPROFILE_ *pProfile) override
        {
            if (!pProfile || !tt_mem_writable(pProfile, sizeof(TF_INPUTPROCESSORPROFILE_))) return E_INVALIDARG;
            memset(pProfile, 0, sizeof(*pProfile));
            if (dwProfileType == TF_PROFILETYPE_KEYBOARDLAYOUT_) {
                pProfile->dwProfileType = TF_PROFILETYPE_KEYBOARDLAYOUT_;
                pProfile->langid = langid ? langid : current_langid();
                pProfile->catid = GUID_TFCAT_TIP_KEYBOARD_;
                pProfile->hkl = hkl ? hkl : current_hkl();
                pProfile->dwFlags = TF_IPP_FLAG_ACTIVE_ | TF_IPP_FLAG_ENABLED_;
                return S_OK;
            }
            GUID c, gp;
            if (!SinkTable::read_refguid(clsid, &c) || !SinkTable::read_refguid(guidProfile, &gp)) return E_INVALIDARG;
            TF_INPUTPROCESSORPROFILE_ res{};
            bool found = false;
            pthread_mutex_lock(&g_ipp_lock);
            for (const auto &p : g_profiles) {
                if (p.clsid == c && p.langid == langid && p.guidProfile == gp) {
                    res.dwProfileType = TF_PROFILETYPE_INPUTPROCESSOR_;
                    res.langid = p.langid;
                    res.clsid = p.clsid;
                    res.guidProfile = p.guidProfile;
                    res.catid = p.catid;
                    res.hklSubstitute = p.hkl_sub;
                    res.dwFlags = (p.active ? TF_IPP_FLAG_ACTIVE_ : 0) | (p.enabled ? TF_IPP_FLAG_ENABLED_ : 0);
                    found = true;
                    break;
                }
            }
            pthread_mutex_unlock(&g_ipp_lock);
            if (!found) return E_FAIL;
            *pProfile = res;
            return S_OK;
        }
        HRESULT WINAPI EnumProfiles(LANGID langid, IEnumTfInputProcessorProfiles_ **ppEnum) override
        {
            if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
            std::vector<TF_INPUTPROCESSORPROFILE_> items;
            auto hkls = query_hkl_list();
            HKL_ cur = current_hkl();
            for (HKL_ h : hkls) {
                LANGID l = (LANGID)((uintptr_t)h & 0xFFFFu);
                if (langid != 0 && l != langid) continue;
                TF_INPUTPROCESSORPROFILE_ p {};
                p.dwProfileType = TF_PROFILETYPE_KEYBOARDLAYOUT_;
                p.langid = l ? l : 0x0409u;
                p.catid = GUID_TFCAT_TIP_KEYBOARD_;
                p.hkl = h;
                p.dwFlags = TF_IPP_FLAG_ENABLED_ | (h == cur ? TF_IPP_FLAG_ACTIVE_ : 0);
                items.push_back(p);
            }
            pthread_mutex_lock(&g_ipp_lock);
            size_t add_n = 0;
            for (const auto &sp : g_profiles) if (langid == 0 || sp.langid == langid) add_n++;
            if (add_n && !tt::try_vec_grow(items, items.size() + add_n)) {
                pthread_mutex_unlock(&g_ipp_lock);
                *ppEnum = nullptr;
                return E_OUTOFMEMORY;
            }
            for (const auto &sp : g_profiles) {
                if (langid != 0 && sp.langid != langid) continue;
                TF_INPUTPROCESSORPROFILE_ p {};
                p.dwProfileType = TF_PROFILETYPE_INPUTPROCESSOR_;
                p.langid = sp.langid;
                p.clsid = sp.clsid;
                p.guidProfile = sp.guidProfile;
                p.catid = sp.catid;
                p.hklSubstitute = sp.hkl_sub;
                p.dwFlags = (sp.enabled ? TF_IPP_FLAG_ENABLED_ : 0) | (sp.active ? TF_IPP_FLAG_ACTIVE_ : 0);
                items.push_back(p);
            }
            pthread_mutex_unlock(&g_ipp_lock);
            auto *e = new (std::nothrow) TfValEnum<IEnumTfInputProcessorProfiles_, TF_INPUTPROCESSORPROFILE_,
                                                   &IID_IEnumTfInputProcessorProfiles_>(std::move(items));
            if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
            *ppEnum = e;
            return S_OK;
        }
        HRESULT WINAPI ReleaseInputProcessor(const GUID &rclsid, DWORD dwFlags) override
        {
            (void)dwFlags;
            GUID c{};
            if (!SinkTable::read_refguid(rclsid, &c)) return E_INVALIDARG;
            pthread_mutex_lock(&g_ipp_lock);
            for (auto &p : g_profiles) {
                if (p.clsid == c) p.active = false;
            }
            pthread_mutex_unlock(&g_ipp_lock);
            DWORD tid = current_tid();
            ThreadMgrImpl *tm = nullptr;
            {
                tt::ScopedLock lk(g_tm_lock);
                auto it = g_thread_mgrs.find(tid);
                if (it != g_thread_mgrs.end() && it->second->try_addref()) tm = it->second;
            }
            if (tm) {
                tt::UnwindUndo tm_guard(tm, [](void *p) { static_cast<ThreadMgrImpl *>(p)->Release(); });
                tm->release_active_tip(c);
                tm_guard.end();
                tm->Release();
            }
            return S_OK;
        }
        HRESULT WINAPI RegisterProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile,
                                       const WCHAR *pchDesc, ULONG cchDesc, const WCHAR *pchIconFile,
                                       ULONG cchFile, ULONG uIconIndex, HKL_ hklsubstitute,
                                       DWORD dwPreferredLayout, BOOL bEnabledByDefault, DWORD dwFlags) override
        {
            (void)dwPreferredLayout; (void)dwFlags;
            HRESULT hr = o_->AddLanguageProfile(rclsid, langid, guidProfile, pchDesc, cchDesc, pchIconFile, cchFile, uIconIndex);
            if (hr != S_OK) return hr;
            if (hklsubstitute) o_->SubstituteKeyboardLayout(rclsid, langid, guidProfile, hklsubstitute);
            o_->EnableLanguageProfile(rclsid, langid, guidProfile, bEnabledByDefault);
            return S_OK;
        }
        HRESULT WINAPI UnregisterProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile, DWORD dwFlags) override
        {
            (void)dwFlags;
            return o_->RemoveLanguageProfile(rclsid, langid, guidProfile);
        }
        HRESULT WINAPI GetActiveProfile(const GUID &catid, TF_INPUTPROCESSORPROFILE_ *pProfile) override
        {
            if (!pProfile || !tt_mem_writable(pProfile, sizeof(TF_INPUTPROCESSORPROFILE_))) return E_INVALIDARG;
            memset(pProfile, 0, sizeof(*pProfile));
            GUID cat;
            if (!SinkTable::read_refguid(catid, &cat)) return E_INVALIDARG;
            TF_INPUTPROCESSORPROFILE_ res{};
            bool found = false;
            pthread_mutex_lock(&g_ipp_lock);
            for (const auto &sp : g_profiles) {
                if (sp.active && sp.catid == cat) {
                    res.dwProfileType = TF_PROFILETYPE_INPUTPROCESSOR_;
                    res.langid = sp.langid;
                    res.clsid = sp.clsid;
                    res.guidProfile = sp.guidProfile;
                    res.catid = sp.catid;
                    res.hklSubstitute = sp.hkl_sub;
                    res.dwFlags = TF_IPP_FLAG_ACTIVE_ | TF_IPP_FLAG_ENABLED_;
                    found = true;
                    break;
                }
            }
            LANGID ov = g_override_lang;
            pthread_mutex_unlock(&g_ipp_lock);
            if (found) {
                *pProfile = res;
                return S_OK;
            }
            if (cat == GUID_TFCAT_TIP_KEYBOARD_) {
                pProfile->dwProfileType = TF_PROFILETYPE_KEYBOARDLAYOUT_;
                pProfile->langid = ov ? ov : current_langid();
                pProfile->catid = GUID_TFCAT_TIP_KEYBOARD_;
                pProfile->hkl = current_hkl();
                pProfile->dwFlags = TF_IPP_FLAG_ACTIVE_ | TF_IPP_FLAG_ENABLED_;
                return S_OK;
            }
            return S_FALSE;
        }
    } mgr_tearoff_;

public:
    InputProcessorProfilesImpl() : source_tearoff_(this, &sinks_), mgr_tearoff_(this) { obj_inc(); }
    ~InputProcessorProfilesImpl() { sinks_.detach_all_no_release(); obj_dec(); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<InputProcessorProfilesImpl *>(p);
        if (!self || tt_unwind_ending) return;
        tt::UnwindUndo retry(self, destroy);
        ComBox<IUnknown> s;
        while (self->sinks_.pop_one(s)) {
            auto *sh = s.detach();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (sh) sh->release();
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

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_ITfInputProcessorProfiles_) iface = static_cast<ITfInputProcessorProfiles_ *>(this);
        else if (g == IID_ITfInputProcessorProfileMgr_) iface = static_cast<ITfInputProcessorProfileMgr_ *>(&mgr_tearoff_);
        else if (g == IID_ITfSource_) iface = static_cast<ITfSource_ *>(&source_tearoff_);
        else return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<ITfInputProcessorProfiles_ *>(this));
    }

    HRESULT WINAPI Register(const GUID &rclsid) override
    {
        GUID c;
        if (!SinkTable::read_refguid(rclsid, &c)) return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        if (std::find(g_registered_tips.begin(), g_registered_tips.end(), c) == g_registered_tips.end()) {
            if (!tt::try_vec_grow(g_registered_tips, g_registered_tips.size() + 1u)) {
                pthread_mutex_unlock(&g_ipp_lock);
                return E_OUTOFMEMORY;
            }
            g_registered_tips.push_back(c);
        }
        pthread_mutex_unlock(&g_ipp_lock);
        return S_OK;
    }

    HRESULT WINAPI Unregister(const GUID &rclsid) override
    {
        GUID c;
        if (!SinkTable::read_refguid(rclsid, &c)) return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        g_registered_tips.erase(std::remove(g_registered_tips.begin(), g_registered_tips.end(), c), g_registered_tips.end());
        g_profiles.erase(std::remove_if(g_profiles.begin(), g_profiles.end(),
                         [&](const StoredProfile &p) { return p.clsid == c; }), g_profiles.end());
        pthread_mutex_unlock(&g_ipp_lock);
        return S_OK;
    }

    HRESULT WINAPI AddLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile,
                                      const WCHAR *pchDesc, ULONG cchDesc, const WCHAR *pchIconFile,
                                      ULONG cchFile, ULONG uIconIndex) override
    {
        GUID c, gp;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(guidProfile, &gp)) return E_INVALIDARG;

        StoredProfile sp;
        sp.clsid = c;
        sp.langid = langid;
        sp.guidProfile = gp;
        if (cchDesc > 0) {
            HRESULT chr = ctf_copy_guest_wstr_n(pchDesc, (size_t)cchDesc, sp.desc);
            if (chr < 0) return chr;
        }
        if (cchFile > 0) {
            HRESULT chr = ctf_copy_guest_wstr_n(pchIconFile, (size_t)cchFile, sp.icon_file);
            if (chr < 0) return chr;
        }
        sp.icon_index = uIconIndex;

        pthread_mutex_lock(&g_ipp_lock);
        for (auto &p : g_profiles) {
            if (p.clsid == c && p.langid == langid && p.guidProfile == gp) {
                p = std::move(sp);
                pthread_mutex_unlock(&g_ipp_lock);
                return S_OK;
            }
        }
        if (!tt::try_vec_grow(g_profiles, g_profiles.size() + 1u)) {
            pthread_mutex_unlock(&g_ipp_lock);
            return E_OUTOFMEMORY;
        }
        g_profiles.push_back(std::move(sp));
        pthread_mutex_unlock(&g_ipp_lock);
        return S_OK;
    }

    HRESULT WINAPI RemoveLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile) override
    {
        GUID c, gp;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(guidProfile, &gp)) return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        g_profiles.erase(std::remove_if(g_profiles.begin(), g_profiles.end(),
                         [&](const StoredProfile &p) {
                             return p.clsid == c && p.langid == langid && p.guidProfile == gp;
                         }), g_profiles.end());
        pthread_mutex_unlock(&g_ipp_lock);
        return S_OK;
    }

    HRESULT WINAPI EnumInputProcessorInfo(IEnumGUID_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        auto copy = g_registered_tips;
        pthread_mutex_unlock(&g_ipp_lock);
        EnumGuidImpl *e = new (std::nothrow) EnumGuidImpl(std::move(copy));
        if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }

    HRESULT WINAPI GetDefaultLanguageProfile(LANGID langid, const GUID &catid, GUID *pclsid, GUID *pguidProfile) override
    {
        if (!pclsid || !tt_mem_writable(pclsid, sizeof(GUID)) ||
            !pguidProfile || !tt_mem_writable(pguidProfile, sizeof(GUID)))
            return E_INVALIDARG;
        GUID cat;
        if (!SinkTable::read_refguid(catid, &cat)) return E_INVALIDARG;
        GUID out_clsid = GUID_NULL_, out_gp = GUID_NULL_;
        bool found = false;
        pthread_mutex_lock(&g_ipp_lock);
        for (const auto &p : g_profiles) {
            if (p.langid == langid && p.catid == cat && p.enabled && p.is_default) {
                out_clsid = p.clsid;
                out_gp = p.guidProfile;
                found = true;
                break;
            }
        }
        if (!found) {
            for (const auto &p : g_profiles) {
                if (p.langid == langid && p.catid == cat && p.enabled) {
                    out_clsid = p.clsid;
                    out_gp = p.guidProfile;
                    found = true;
                    break;
                }
            }
        }
        pthread_mutex_unlock(&g_ipp_lock);
        *pclsid = out_clsid;
        *pguidProfile = out_gp;
        return found ? S_OK : S_FALSE;
    }

    HRESULT WINAPI SetDefaultLanguageProfile(LANGID langid, const GUID &rclsid, const GUID &guidProfiles) override
    {
        GUID c{}, gp{};
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(guidProfiles, &gp))
            return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        if (c == GUID_NULL_ && gp == GUID_NULL_) {
            for (auto &p : g_profiles) {
                if (p.langid == langid) p.is_default = false;
            }
            pthread_mutex_unlock(&g_ipp_lock);
            return S_OK;
        }
        GUID target_cat = GUID_TFCAT_TIP_KEYBOARD_;
        bool exists = false;
        for (const auto &p : g_profiles) {
            if (p.clsid == c && p.langid == langid && p.guidProfile == gp) {
                target_cat = p.catid;
                exists = true;
                break;
            }
        }
        if (!exists) {
            pthread_mutex_unlock(&g_ipp_lock);
            return E_INVALIDARG;
        }
        for (auto &p : g_profiles) {
            if (p.langid == langid && p.catid == target_cat)
                p.is_default = (p.clsid == c && p.guidProfile == gp);
        }
        pthread_mutex_unlock(&g_ipp_lock);
        return S_OK;
    }

    HRESULT WINAPI ActivateLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfiles) override
    {
        GUID c, gp;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(guidProfiles, &gp)) return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        bool exists = false;
        for (const auto &p : g_profiles) {
            if (p.clsid == c && p.langid == langid && p.guidProfile == gp) {
                exists = true;
                break;
            }
        }
        if (!exists) {
            pthread_mutex_unlock(&g_ipp_lock);
            return E_INVALIDARG;
        }
        for (auto &p : g_profiles) {
            if (p.clsid == c)
                p.active = (p.langid == langid && p.guidProfile == gp);
        }
        pthread_mutex_unlock(&g_ipp_lock);
        return S_OK;
    }

    HRESULT WINAPI GetActiveLanguageProfile(const GUID &rclsid, LANGID *plangid, GUID *pguidProfile) override
    {
        if (!plangid || !tt_mem_writable(plangid, sizeof(LANGID)) ||
            !pguidProfile || !tt_mem_writable(pguidProfile, sizeof(GUID)))
            return E_INVALIDARG;
        GUID c;
        if (!SinkTable::read_refguid(rclsid, &c)) return E_INVALIDARG;
        LANGID out_lang = 0;
        GUID out_gp = GUID_NULL_;
        bool found = false;
        pthread_mutex_lock(&g_ipp_lock);
        for (const auto &p : g_profiles) {
            if (p.clsid == c && p.active) {
                out_lang = p.langid;
                out_gp = p.guidProfile;
                found = true;
                break;
            }
        }
        pthread_mutex_unlock(&g_ipp_lock);
        *plangid = out_lang;
        *pguidProfile = out_gp;
        return found ? S_OK : S_FALSE;
    }

    HRESULT WINAPI GetLanguageProfileDescription(const GUID &rclsid, LANGID langid,
                                                 const GUID &guidProfile, BSTR *pbstrProfile) override
    {
        if (!pbstrProfile || !tt_mem_writable(pbstrProfile, sizeof(BSTR))) return E_INVALIDARG;
        *pbstrProfile = nullptr;
        GUID c, gp;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(guidProfile, &gp)) return E_INVALIDARG;
        std::u16string desc;
        bool found = false;
        pthread_mutex_lock(&g_ipp_lock);
        for (const auto &p : g_profiles) {
            if (p.clsid == c && p.langid == langid && p.guidProfile == gp) {
                desc = p.desc;
                found = true;
                break;
            }
        }
        pthread_mutex_unlock(&g_ipp_lock);
        if (!found) return E_FAIL;
        *pbstrProfile = tt_alloc_bstr(desc);
        return *pbstrProfile ? S_OK : E_OUTOFMEMORY;
    }

    HRESULT WINAPI GetCurrentLanguage(LANGID *plangid) override
    {
        if (!plangid || !tt_mem_writable(plangid, sizeof(LANGID))) return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        LANGID ov = g_override_lang;
        pthread_mutex_unlock(&g_ipp_lock);
        *plangid = ov ? ov : current_langid();
        return S_OK;
    }

    HRESULT WINAPI ChangeCurrentLanguage(LANGID langid) override
    {
        if (langid == 0) return E_FAIL;
        pthread_mutex_lock(&g_ipp_lock);
        g_override_lang = langid;
        pthread_mutex_unlock(&g_ipp_lock);
        return S_OK;
    }

    HRESULT WINAPI GetLanguageList(LANGID **ppLangId, ULONG *pulCount) override
    {
        if (!ppLangId || !tt_mem_writable(ppLangId, sizeof(void *)) ||
            !pulCount || !tt_mem_writable(pulCount, sizeof(ULONG)))
            return E_INVALIDARG;
        auto hkls = query_hkl_list();
        std::vector<LANGID> langs;
        for (HKL_ h : hkls) {
            LANGID l = (LANGID)((uintptr_t)h & 0xFFFFu);
            if (!l) l = 0x0409u;
            if (std::find(langs.begin(), langs.end(), l) == langs.end()) langs.push_back(l);
        }
        LANGID *arr = (LANGID *)tt_CoTaskMemAlloc(langs.size() * sizeof(LANGID));
        if (!arr) { *ppLangId = nullptr; *pulCount = 0; return E_OUTOFMEMORY; }
        memcpy(arr, langs.data(), langs.size() * sizeof(LANGID));
        ULONG out_cnt = (ULONG)langs.size();
        if (!tt_poke_copy(pulCount, &out_cnt, sizeof(out_cnt)) ||
            !tt_poke_copy(ppLangId, &arr, sizeof(arr))) {
            tt_CoTaskMemFree(arr);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI EnumLanguageProfiles(LANGID langid, IEnumTfLanguageProfiles_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        std::vector<TF_LANGUAGEPROFILE_> items;
        pthread_mutex_lock(&g_ipp_lock);
        size_t match_n = 0;
        for (const auto &p : g_profiles) if (langid == 0 || p.langid == langid) match_n++;
        if (match_n && !tt::try_vec_grow(items, match_n)) {
            pthread_mutex_unlock(&g_ipp_lock);
            *ppEnum = nullptr;
            return E_OUTOFMEMORY;
        }
        for (const auto &p : g_profiles) {
            if (langid != 0 && p.langid != langid) continue;
            TF_LANGUAGEPROFILE_ lp {};
            lp.clsid = p.clsid;
            lp.langid = p.langid;
            lp.catid = p.catid;
            lp.fActive = p.active ? TRUE : FALSE;
            lp.guidProfile = p.guidProfile;
            items.push_back(lp);
        }
        pthread_mutex_unlock(&g_ipp_lock);
        for (auto &lp : items) lp.catid = lookup_tip_category(lp.clsid, lp.catid);
        auto *e = new (std::nothrow) TfValEnum<IEnumTfLanguageProfiles_, TF_LANGUAGEPROFILE_, &IID_IEnumTfLanguageProfiles_>(std::move(items));
        if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }

    HRESULT WINAPI EnableLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile, BOOL fEnable) override
    {
        GUID c, gp;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(guidProfile, &gp)) return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        for (auto &p : g_profiles) {
            if (p.clsid == c && p.langid == langid && p.guidProfile == gp) {
                p.enabled = (fEnable != 0);
                pthread_mutex_unlock(&g_ipp_lock);
                return S_OK;
            }
        }
        pthread_mutex_unlock(&g_ipp_lock);
        return E_FAIL;
    }

    HRESULT WINAPI IsEnabledLanguageProfile(const GUID &rclsid, LANGID langid, const GUID &guidProfile, BOOL *pfEnable) override
    {
        if (!pfEnable || !tt_mem_writable(pfEnable, sizeof(BOOL))) return E_INVALIDARG;
        GUID c, gp;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(guidProfile, &gp)) return E_INVALIDARG;
        BOOL en = TRUE;
        pthread_mutex_lock(&g_ipp_lock);
        for (const auto &p : g_profiles) {
            if (p.clsid == c && p.langid == langid && p.guidProfile == gp) {
                en = p.enabled ? TRUE : FALSE;
                break;
            }
        }
        pthread_mutex_unlock(&g_ipp_lock);
        *pfEnable = en;
        return S_OK;
    }

    HRESULT WINAPI EnableLanguageProfileByDefault(const GUID &rclsid, LANGID langid, const GUID &guidProfile, BOOL fEnable) override
    {
        return EnableLanguageProfile(rclsid, langid, guidProfile, fEnable);
    }

    HRESULT WINAPI SubstituteKeyboardLayout(const GUID &rclsid, LANGID langid, const GUID &guidProfile, HKL_ hKL) override
    {
        GUID c, gp;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(guidProfile, &gp)) return E_INVALIDARG;
        pthread_mutex_lock(&g_ipp_lock);
        for (auto &p : g_profiles) {
            if (p.clsid == c && p.langid == langid && p.guidProfile == gp) {
                p.hkl_sub = hKL;
                pthread_mutex_unlock(&g_ipp_lock);
                return S_OK;
            }
        }
        pthread_mutex_unlock(&g_ipp_lock);
        return E_FAIL;
    }
};

/* ================================================================== CategoryMgr */

struct CatTriple {
    GUID clsid;
    GUID catid;
    GUID item;
};

static std::vector<CatTriple> g_cat_triples;
static std::map<GUID, std::u16string, GuidLess> g_guid_descs;
static std::map<GUID, DWORD, GuidLess> g_guid_dwords;

static bool guid_key_less(const GUID &a, const GUID &b)
{
    if (a.d1 != b.d1) return a.d1 < b.d1;
    if (a.d2 != b.d2) return a.d2 < b.d2;
    if (a.d3 != b.d3) return a.d3 < b.d3;
    return memcmp(a.d4, b.d4, 8) < 0;
}

static GUID lookup_tip_category(const GUID &clsid, const GUID &fallback)
{
    GUID best = fallback;
    bool matched = false;
    pthread_mutex_lock(&g_cat_lock);
    for (const auto &t : g_cat_triples) {
        if (t.item == clsid) {
            if (!matched || guid_key_less(t.catid, best)) {
                best = t.catid;
                matched = true;
            }
        }
    }
    pthread_mutex_unlock(&g_cat_lock);
    return best;
}

class CategoryMgrImpl final : public tt::Com<CategoryMgrImpl, ITfCategoryMgr_> {
public:
    CategoryMgrImpl() { obj_inc(); }
    ~CategoryMgrImpl() { obj_dec(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfCategoryMgr_ });
    }

    HRESULT WINAPI RegisterCategory(const GUID &rclsid, const GUID &rcatid, const GUID &rguid) override
    {
        GUID c, cat, g;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(rcatid, &cat) || !SinkTable::read_refguid(rguid, &g))
            return E_INVALIDARG;
        pthread_mutex_lock(&g_cat_lock);
        for (const auto &t : g_cat_triples) {
            if (t.clsid == c && t.catid == cat && t.item == g) {
                pthread_mutex_unlock(&g_cat_lock);
                return S_OK;
            }
        }
        if (!tt::try_vec_grow(g_cat_triples, g_cat_triples.size() + 1u)) {
            pthread_mutex_unlock(&g_cat_lock);
            return E_OUTOFMEMORY;
        }
        g_cat_triples.push_back({ c, cat, g });
        pthread_mutex_unlock(&g_cat_lock);
        return S_OK;
    }

    HRESULT WINAPI UnregisterCategory(const GUID &rclsid, const GUID &rcatid, const GUID &rguid) override
    {
        GUID c, cat, g;
        if (!SinkTable::read_refguid(rclsid, &c) || !SinkTable::read_refguid(rcatid, &cat) || !SinkTable::read_refguid(rguid, &g))
            return E_INVALIDARG;
        pthread_mutex_lock(&g_cat_lock);
        g_cat_triples.erase(std::remove_if(g_cat_triples.begin(), g_cat_triples.end(),
            [&](const CatTriple &t) { return t.clsid == c && t.catid == cat && t.item == g; }),
            g_cat_triples.end());
        pthread_mutex_unlock(&g_cat_lock);
        return S_OK;
    }

    HRESULT WINAPI EnumCategoriesInItem(const GUID &rguid, IEnumGUID_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        std::vector<GUID> res;
        pthread_mutex_lock(&g_cat_lock);
        for (const auto &t : g_cat_triples) {
            if (t.item == g && std::find(res.begin(), res.end(), t.catid) == res.end()) {
                if (!tt::try_vec_grow(res, res.size() + 1u)) {
                    pthread_mutex_unlock(&g_cat_lock);
                    *ppEnum = nullptr;
                    return E_OUTOFMEMORY;
                }
                res.push_back(t.catid);
            }
        }
        pthread_mutex_unlock(&g_cat_lock);
        EnumGuidImpl *e = new (std::nothrow) EnumGuidImpl(std::move(res));
        if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }

    HRESULT WINAPI EnumItemsInCategory(const GUID &rcatid, IEnumGUID_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        GUID cat;
        if (!SinkTable::read_refguid(rcatid, &cat)) return E_INVALIDARG;
        std::vector<GUID> res;
        pthread_mutex_lock(&g_cat_lock);
        for (const auto &t : g_cat_triples) {
            if (t.catid == cat && std::find(res.begin(), res.end(), t.item) == res.end()) {
                if (!tt::try_vec_grow(res, res.size() + 1u)) {
                    pthread_mutex_unlock(&g_cat_lock);
                    *ppEnum = nullptr;
                    return E_OUTOFMEMORY;
                }
                res.push_back(t.item);
            }
        }
        pthread_mutex_unlock(&g_cat_lock);
        EnumGuidImpl *e = new (std::nothrow) EnumGuidImpl(std::move(res));
        if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }

    HRESULT WINAPI FindClosestCategory(const GUID &rguid, GUID *pcatid, const GUID **ppcatidList, ULONG ulCount) override
    {
        if (!pcatid || !tt_mem_writable(pcatid, sizeof(GUID))) return E_INVALIDARG;
        *pcatid = GUID_NULL_;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        tt::TryBuf list_tb;
        if (ulCount > 0) {
            size_t bytes = 0;
            if (!ppcatidList || __builtin_mul_overflow((size_t)ulCount, sizeof(const GUID *), &bytes) ||
                !tt_mem_readable(ppcatidList, bytes))
                return E_INVALIDARG;
            for (ULONG i = 0; i < ulCount; i++) {
                const GUID *gp = nullptr;
                if (!tt_peek_copy(&gp, ppcatidList + i, sizeof gp)) return E_INVALIDARG;
                GUID tmp{};
                if (gp && tt_peek_copy(&tmp, gp, sizeof tmp)) {
                    if (!list_tb.append(&tmp, sizeof tmp)) return E_OUTOFMEMORY;
                }
            }
        }
        const GUID *list_ptr = reinterpret_cast<const GUID *>(list_tb.data());
        size_t list_n = list_tb.size() / sizeof(GUID);
        GUID found = GUID_NULL_;
        bool matched = false;
        pthread_mutex_lock(&g_cat_lock);
        for (const auto &t : g_cat_triples) {
            if (!(t.item == g)) continue;
            if (ulCount == 0) {
                if (!matched || guid_key_less(t.catid, found)) {
                    found = t.catid;
                    matched = true;
                }
                continue;
            }
            for (size_t i = 0; i < list_n; i++) {
                if (t.catid == list_ptr[i]) {
                    found = t.catid;
                    matched = true;
                    break;
                }
            }
            if (matched) break;
        }
        pthread_mutex_unlock(&g_cat_lock);
        if (matched) { *pcatid = found; return S_OK; }
        return ulCount == 0 ? S_OK : S_FALSE;
    }

    HRESULT WINAPI RegisterGUIDDescription(const GUID &rclsid, const GUID &rguid, const WCHAR *pchDesc, ULONG cch) override
    {
        (void)rclsid;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        std::u16string s;
        if (cch > 0) {
            HRESULT chr = ctf_copy_guest_wstr_n(pchDesc, (size_t)cch, s);
            if (chr < 0) return chr;
        }
        pthread_mutex_lock(&g_cat_lock);
        if (g_guid_descs.find(g) == g_guid_descs.end() && !ctf_map_can_insert(g_guid_descs)) {
            pthread_mutex_unlock(&g_cat_lock);
            return E_OUTOFMEMORY;
        }
        g_guid_descs[g] = std::move(s);
        pthread_mutex_unlock(&g_cat_lock);
        return S_OK;
    }

    HRESULT WINAPI UnregisterGUIDDescription(const GUID &rclsid, const GUID &rguid) override
    {
        (void)rclsid;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        pthread_mutex_lock(&g_cat_lock);
        g_guid_descs.erase(g);
        pthread_mutex_unlock(&g_cat_lock);
        return S_OK;
    }

    HRESULT WINAPI GetGUIDDescription(const GUID &rguid, BSTR *pbstrDesc) override
    {
        BSTR null_bstr = nullptr;
        if (!pbstrDesc || !tt_poke_copy(pbstrDesc, &null_bstr, sizeof(null_bstr))) return E_INVALIDARG;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        std::u16string s;
        bool found = false, oom = false;
        pthread_mutex_lock(&g_cat_lock);
        auto it = g_guid_descs.find(g);
        if (it != g_guid_descs.end()) {
            if (!tt::try_str_reserve(s, it->second.size())) oom = true;
            else { s = it->second; found = true; }
        }
        pthread_mutex_unlock(&g_cat_lock);
        if (oom) return E_OUTOFMEMORY;
        if (!found) return E_FAIL;
        BSTR b = tt_alloc_bstr(s);
        if (!b) return E_OUTOFMEMORY;
        if (!tt_poke_copy(pbstrDesc, &b, sizeof(b))) {
            tt_SysFreeString(b);
            return E_INVALIDARG;
        }
        return S_OK;
    }

    HRESULT WINAPI RegisterGUIDDWORD(const GUID &rclsid, const GUID &rguid, DWORD dw) override
    {
        (void)rclsid;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        pthread_mutex_lock(&g_cat_lock);
        if (g_guid_dwords.find(g) == g_guid_dwords.end() && !ctf_map_can_insert(g_guid_dwords)) {
            pthread_mutex_unlock(&g_cat_lock);
            return E_OUTOFMEMORY;
        }
        g_guid_dwords[g] = dw;
        pthread_mutex_unlock(&g_cat_lock);
        return S_OK;
    }

    HRESULT WINAPI UnregisterGUIDDWORD(const GUID &rclsid, const GUID &rguid) override
    {
        (void)rclsid;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        pthread_mutex_lock(&g_cat_lock);
        g_guid_dwords.erase(g);
        pthread_mutex_unlock(&g_cat_lock);
        return S_OK;
    }

    HRESULT WINAPI GetGUIDDWORD(const GUID &rguid, DWORD *pdw) override
    {
        if (!pdw || !tt_mem_writable(pdw, sizeof(DWORD))) return E_INVALIDARG;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        DWORD val = 0;
        bool found = false;
        pthread_mutex_lock(&g_cat_lock);
        auto it = g_guid_dwords.find(g);
        if (it != g_guid_dwords.end()) { val = it->second; found = true; }
        pthread_mutex_unlock(&g_cat_lock);
        *pdw = val;
        return found ? S_OK : E_FAIL;
    }

    HRESULT WINAPI RegisterGUID(const GUID &rguid, TfGuidAtom *pguidatom) override
    {
        if (!pguidatom || !tt_mem_writable(pguidatom, sizeof(TfGuidAtom))) return E_INVALIDARG;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        *pguidatom = tf_register_guid_atom(g);
        return S_OK;
    }

    HRESULT WINAPI GetGUID(TfGuidAtom guidatom, GUID *pguid) override
    {
        if (!pguid || !tt_mem_writable(pguid, sizeof(GUID))) return E_INVALIDARG;
        GUID out = GUID_NULL_;
        bool found = false;
        pthread_mutex_lock(&g_cat_lock);
        auto it = g_atom_to_guid.find(guidatom);
        if (it != g_atom_to_guid.end()) { out = it->second; found = true; }
        pthread_mutex_unlock(&g_cat_lock);
        *pguid = out;
        return found ? S_OK : E_FAIL;
    }

    HRESULT WINAPI IsEqualTfGuidAtom(TfGuidAtom guidatom, const GUID &rguid, BOOL *pfEqual) override
    {
        if (!pfEqual || !tt_mem_writable(pfEqual, sizeof(BOOL))) return E_INVALIDARG;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        BOOL eq = FALSE;
        pthread_mutex_lock(&g_cat_lock);
        auto it = g_atom_to_guid.find(guidatom);
        eq = (it != g_atom_to_guid.end() && it->second == g) ? TRUE : FALSE;
        pthread_mutex_unlock(&g_cat_lock);
        *pfEqual = eq;
        return S_OK;
    }
};

/* ================================================================== DisplayAttributeMgr */

class DisplayAttributeMgrImpl final : public tt::Com<DisplayAttributeMgrImpl, ITfDisplayAttributeMgr_> {
public:
    DisplayAttributeMgrImpl() { obj_inc(); }
    ~DisplayAttributeMgrImpl() { obj_dec(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfDisplayAttributeMgr_ });
    }
    HRESULT WINAPI OnUpdateInfo() override { return S_OK; }
    HRESULT WINAPI EnumDisplayAttributeInfo(IEnumTfDisplayAttributeInfo_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        auto *e = new (std::nothrow) TfObjEnum<IEnumTfDisplayAttributeInfo_, ITfDisplayAttributeInfo_, &IID_IEnumTfDisplayAttributeInfo_>({});
        if (!e) { *ppEnum = nullptr; return E_OUTOFMEMORY; }
        *ppEnum = e;
        return S_OK;
    }
    HRESULT WINAPI GetDisplayAttributeInfo(const GUID &guid, ITfDisplayAttributeInfo_ **ppInfo, GUID *pclsidOwner) override
    {
        (void)guid;
        if (!ppInfo || !tt_mem_writable(ppInfo, sizeof(void *))) return E_INVALIDARG;
        *ppInfo = nullptr;
        if (pclsidOwner && tt_mem_writable(pclsidOwner, sizeof(GUID))) *pclsidOwner = GUID_NULL_;
        return E_FAIL;
    }
};

/* ================================================================== LangBarItemMgr & LangBarMgr */

class LangBarItemMgrImpl;
static pthread_mutex_t g_langbar_mgrs_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<LangBarItemMgrImpl *> g_langbar_mgrs;

class LangBarItemMgrImpl final : public ITfLangBarItemMgr_ {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<ComBox<ITfLangBarItem_>> items_;
    struct ItemSinkEntry { DWORD cookie; GUID guid; ComBox<ITfLangBarItemSink_> sink; };
    std::vector<ItemSinkEntry> item_sinks_;
    DWORD next_cookie_ = 1;

public:
    LangBarItemMgrImpl()
    {
        obj_inc();
        pthread_mutex_lock(&g_langbar_mgrs_lock);
        if (tt::try_vec_grow(g_langbar_mgrs, g_langbar_mgrs.size() + 1u))
            g_langbar_mgrs.push_back(this);
        pthread_mutex_unlock(&g_langbar_mgrs_lock);
    }
    ~LangBarItemMgrImpl()
    {
        for (auto &it : items_) (void)it.detach();
        items_.clear();
        for (auto &sk : item_sinks_) (void)sk.sink.detach();
        item_sinks_.clear();
        pthread_mutex_destroy(&lock_);
        obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<LangBarItemMgrImpl *>(p);
        if (!self || tt_unwind_ending) return;
        pthread_mutex_lock(&g_langbar_mgrs_lock);
        for (auto it = g_langbar_mgrs.begin(); it != g_langbar_mgrs.end(); ++it) {
            if (*it == self) { g_langbar_mgrs.erase(it); break; }
        }
        pthread_mutex_unlock(&g_langbar_mgrs_lock);
        if (!self->items_.empty() || !self->item_sinks_.empty()) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->items_.empty()) {
                auto *ih = self->items_.back().detach();
                self->items_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (ih) ih->release();
            }
            while (!self->item_sinks_.empty()) {
                auto *sh = self->item_sinks_.back().sink.detach();
                self->item_sinks_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (sh) sh->release();
            }
            retry.end();
        }
        delete self;
    }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        HRESULT hr = probe_qi_iid(tt_refiid_ptr(iid), out, &g);
        if (hr < 0) return hr;
        if (g == IID_IUnknown || g == IID_ITfLangBarItemMgr_) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<ITfLangBarItemMgr_ *>(this), static_cast<ITfLangBarItemMgr_ *>(this));
        }
        return E_NOINTERFACE;
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (r == 0) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    void clear_addins_for_clsid(const GUID &rclsid)
    {
        auto *snapshot = new (std::nothrow) std::vector<ComBox<ITfLangBarItem_>>();
        auto *to_remove = new (std::nothrow) std::vector<ITfLangBarItem_ *>();
        auto *dropped = new (std::nothrow) std::vector<ComBox<ITfLangBarItem_>>();
        if (!snapshot || !to_remove || !dropped) { delete snapshot; delete to_remove; delete dropped; return; }
        pthread_mutex_lock(&lock_);
        *snapshot = items_;
        pthread_mutex_unlock(&lock_);

        {
            tt::UnwindUndo drop_guard(dropped, drain_combox_vec<ITfLangBarItem_>);
            tt::UnwindUndo snap_guard(snapshot, drain_combox_vec<ITfLangBarItem_>);
            tt::UnwindUndo rem_guard(to_remove, [](void *p) { delete static_cast<std::vector<ITfLangBarItem_ *> *>(p); });
            for (auto &i : *snapshot) {
                if (!i) continue;
                TF_LANGBARITEMINFO_ info {};
                HRESULT ghr = E_FAIL;
                if (tt_probe_com_iface(i.get(), 4, true)) {
                    tt::AppCall app;
                    ghr = i->GetInfo(&info);
                }
                if (ghr == S_OK && info.clsidService == rclsid)
                    to_remove->push_back(i.get());
            }
            rem_guard.end();
            if (!to_remove->empty()) {
                pthread_mutex_lock(&lock_);
                for (auto *target : *to_remove) {
                    for (auto it = items_.begin(); it != items_.end(); ) {
                        if (*it && it->get() == target) {
                            if (!tt::try_vec_grow(*dropped, dropped->size() + 1u)) break;
                            dropped->push_back(std::move(*it));
                            it = items_.erase(it);
                        } else {
                            ++it;
                        }
                    }
                }
                pthread_mutex_unlock(&lock_);
            }
            delete to_remove;
            drain_combox_vec_elems(*snapshot);
            snap_guard.end();
            delete snapshot;
            drain_combox_vec_elems(*dropped);
            drop_guard.end();
        }
        delete dropped;
    }

    HRESULT WINAPI EnumItems(IEnumTfLangBarItems_ **ppEnum) override
    {
        if (!ppEnum || !tt_mem_writable(ppEnum, sizeof(void *))) return E_INVALIDARG;
        *ppEnum = nullptr;
        struct EnumSnap {
            std::vector<ComBox<ITfLangBarItem_>> copy;
            std::vector<ITfLangBarItem_ *> raw;
            static void cleanup(void *p)
            {
                auto *s = static_cast<EnumSnap *>(p);
                if (!s) return;
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(s, cleanup);
                    drain_combox_vec_elems(s->copy);
                    rearm.end();
                } else {
                    for (auto &b : s->copy) (void)b.detach();
                }
                delete s;
            }
        };
        auto *snap = new (std::nothrow) EnumSnap();
        if (!snap) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        snap->copy = items_;
        pthread_mutex_unlock(&lock_);
        snap->raw.reserve(snap->copy.size());
        for (auto &i : snap->copy) if (i) snap->raw.push_back(i.get());
        tt::UnwindUndo snap_guard(snap, EnumSnap::cleanup);
        auto *e = TfObjEnum<IEnumTfLangBarItems_, ITfLangBarItem_, &IID_IEnumTfLangBarItems_>::create(snap->raw);
        tt::UnwindUndo enum_guard(e, [](void *p) { if (p && !tt_unwind_ending) static_cast<IEnumTfLangBarItems_ *>(p)->Release(); });
        drain_combox_vec_elems(snap->copy);
        snap_guard.end();
        delete snap;
        enum_guard.end();
        if (!e) return E_OUTOFMEMORY;
        *ppEnum = e;
        return S_OK;
    }

    HRESULT WINAPI GetItem(const GUID &rguid, ITfLangBarItem_ **ppItem) override
    {
        if (!ppItem || !tt_mem_writable(ppItem, sizeof(void *))) return E_INVALIDARG;
        *ppItem = nullptr;
        GUID g;
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        auto *copy = new (std::nothrow) std::vector<ComBox<ITfLangBarItem_>>();
        if (!copy) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        *copy = items_;
        pthread_mutex_unlock(&lock_);

        ITfLangBarItem_ *found = nullptr;
        tt::UnwindUndo found_guard(nullptr, unref_raw_com<ITfLangBarItem_>);
        {
            tt::UnwindUndo copy_guard(copy, drain_combox_vec<ITfLangBarItem_>);
            for (auto &i : *copy) {
                if (!i) continue;
                TF_LANGBARITEMINFO_ info {};
                HRESULT ghr = E_FAIL;
                if (tt_probe_com_iface(i.get(), 4, true)) {
                    tt::AppCall app;
                    ghr = i->GetInfo(&info);
                }
                if (ghr == S_OK && info.guidItem == g) {
                    found = i.get();
                    com_safe_addref(found);
                    found_guard.held(found);
                    break;
                }
            }
            drain_combox_vec_elems(*copy);
            copy_guard.end();
        }
        delete copy;
        if (!ctf_poke(ppItem, found)) {
            found_guard.end();
            com_safe_release(found);
            return E_POINTER;
        }
        found_guard.end();
        return found ? S_OK : S_FALSE;
    }

    HRESULT WINAPI AddItem(ITfLangBarItem_ *punk) override
    {
        if (!punk || !tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
        tt::SelfPin<LangBarItemMgrImpl> self_pin(this);
        ComBox<ITfLangBarItem_> box = retain_com(punk, 3);
        if (!box) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        if (!tt::try_vec_grow(items_, items_.size() + 1u)) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY;
        }
        items_.push_back(std::move(box));
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI RemoveItem(ITfLangBarItem_ *punk) override
    {
        if (!punk) return E_INVALIDARG;
        ComBox<ITfLangBarItem_> rel;
        pthread_mutex_lock(&lock_);
        for (auto it = items_.begin(); it != items_.end(); ++it) {
            if (*it && it->get() == punk) { rel = std::move(*it); items_.erase(it); break; }
        }
        pthread_mutex_unlock(&lock_);
        if (!rel) return S_FALSE;
        return S_OK;
    }

    HRESULT WINAPI AdviseItemSink(ITfLangBarItemSink_ *punk, DWORD *pdwCookie, const GUID &rguidItem) override
    {
        if (!punk || !pdwCookie || !tt_mem_writable(pdwCookie, sizeof(DWORD))) return E_INVALIDARG;
        if (!tt_probe_com_iface(punk, 3, true)) return E_INVALIDARG;
        GUID g;
        if (!SinkTable::read_refguid(rguidItem, &g)) return E_INVALIDARG;
        tt::SelfPin<LangBarItemMgrImpl> self_pin(this);
        ComBox<ITfLangBarItemSink_> box = retain_com(punk, 3);
        if (!box) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        if (!tt::try_vec_grow(item_sinks_, item_sinks_.size() + 1u)) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY;
        }
        DWORD c = next_cookie_++;
        if (c == TF_INVALID_COOKIE_) c = next_cookie_++;
        item_sinks_.push_back({ c, g, std::move(box) });
        pthread_mutex_unlock(&lock_);
        if (!ctf_poke(pdwCookie, c)) {
            UnadviseItemSink(c);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI UnadviseItemSink(DWORD dwCookie) override
    {
        ComBox<ITfLangBarItemSink_> rel;
        pthread_mutex_lock(&lock_);
        for (auto it = item_sinks_.begin(); it != item_sinks_.end(); ++it) {
            if (it->cookie == dwCookie) { rel = std::move(it->sink); item_sinks_.erase(it); break; }
        }
        pthread_mutex_unlock(&lock_);
        if (!rel) return CONNECT_E_NOCONNECTION_;
        return S_OK;
    }

    HRESULT WINAPI GetItemFloatingRect(DWORD dwThreadId, const GUID &rguid, RECT_ *prc) override
    {
        (void)dwThreadId;
        if (!prc || !tt_mem_writable(prc, sizeof(RECT_))) return E_INVALIDARG;
        tt::SelfPin<LangBarItemMgrImpl> self_pin(this);
        GUID g{};
        if (!SinkTable::read_refguid(rguid, &g)) return E_INVALIDARG;
        /* Language bar is not floating: Win11 26100 returns zero rect + S_FALSE even for added items. */
        RECT_ z{};
        return ctf_poke(prc, z) ? S_FALSE : E_POINTER;
    }

    HRESULT WINAPI GetItemsStatus(ULONG ulCount, const GUID *prgguid, DWORD *pdwStatus) override
    {
        if (ulCount == 0) return S_OK;
        size_t gbytes = 0, sbytes = 0;
        if (!prgguid || !pdwStatus ||
            __builtin_mul_overflow((size_t)ulCount, sizeof(GUID), &gbytes) ||
            __builtin_mul_overflow((size_t)ulCount, sizeof(DWORD), &sbytes) ||
            !tt_mem_readable(prgguid, gbytes) || !tt_mem_writable(pdwStatus, sbytes))
            return E_INVALIDARG;
        memset(pdwStatus, 0, sbytes);
        return S_OK;
    }

    HRESULT WINAPI GetItemNum(ULONG *pulCount) override
    {
        if (!pulCount || !tt_mem_writable(pulCount, sizeof(ULONG))) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        ULONG n = (ULONG)items_.size();
        pthread_mutex_unlock(&lock_);
        *pulCount = n;
        return S_OK;
    }

    HRESULT WINAPI GetItems(ULONG ulCount, ITfLangBarItem_ **ppItem, TF_LANGBARITEMINFO_ *pInfo,
                            DWORD *pdwStatus, ULONG *pcFetched) override
    {
        if (pcFetched && !tt_mem_writable(pcFetched, sizeof(ULONG))) return E_INVALIDARG;
        if (ulCount > 0) {
            size_t b = 0;
            if (ppItem) {
                if (__builtin_mul_overflow((size_t)ulCount, sizeof(ITfLangBarItem_ *), &b) || !tt_mem_writable(ppItem, b))
                    return E_INVALIDARG;
                memset(ppItem, 0, b);
            }
            if (pInfo && (__builtin_mul_overflow((size_t)ulCount, sizeof(TF_LANGBARITEMINFO_), &b) || !tt_mem_writable(pInfo, b)))
                return E_INVALIDARG;
            if (pdwStatus && (__builtin_mul_overflow((size_t)ulCount, sizeof(DWORD), &b) || !tt_mem_writable(pdwStatus, b)))
                return E_INVALIDARG;
        }
        auto *copy = new (std::nothrow) std::vector<ComBox<ITfLangBarItem_>>();
        if (!copy) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        *copy = items_;
        pthread_mutex_unlock(&lock_);

        ULONG take = (ULONG)std::min((size_t)ulCount, copy->size());
        HRESULT poke_hr = S_OK;
        {
            tt::UnwindUndo copy_guard(copy, drain_combox_vec<ITfLangBarItem_>);
            for (ULONG idx = 0; idx < take; idx++) {
                ITfLangBarItem_ *item = (*copy)[idx].get();
                if (pInfo) {
                    TF_LANGBARITEMINFO_ info {};
                    if (tt_probe_com_iface(item, 4, true)) {
                        tt::AppCall app;
                        item->GetInfo(&info);
                    }
                    if (!tt_poke_copy(&pInfo[idx], &info, sizeof info)) { poke_hr = E_POINTER; break; }
                }
                if (pdwStatus) {
                    DWORD st = 0;
                    if (tt_probe_com_iface(item, 5, true)) {
                        tt::AppCall app;
                        item->GetStatus(&st);
                    }
                    if (!tt_poke_copy(&pdwStatus[idx], &st, sizeof st)) { poke_hr = E_POINTER; break; }
                }
            }
            if (poke_hr == S_OK && ppItem) {
                struct AddedGuard {
                    ITfLangBarItem_ **out;
                    std::vector<ITfLangBarItem_ *> added;
                    void drain()
                    {
                        ITfLangBarItem_ *z = nullptr;
                        while (!added.empty()) {
                            size_t i = added.size() - 1;
                            ITfLangBarItem_ *x = added.back();
                            added.pop_back();
                            tt_poke_copy(&out[i], &z, sizeof z);
                            com_safe_release(x);
                        }
                    }
                    static void cleanup(void *p)
                    {
                        auto *g = static_cast<AddedGuard *>(p);
                        if (!g) return;
                        if (!tt_unwind_ending) {
                            tt::UnwindUndo rearm(g, cleanup);
                            g->drain();
                            rearm.end();
                        }
                        delete g;
                    }
                };
                auto *ag = new (std::nothrow) AddedGuard{ ppItem, {} };
                if (!ag) {
                    drain_combox_vec_elems(*copy);
                    copy_guard.end();
                    delete copy;
                    return E_OUTOFMEMORY;
                }
                tt::UnwindUndo add_guard(ag, AddedGuard::cleanup);
                for (ULONG idx = 0; idx < take; idx++) {
                    ITfLangBarItem_ *item = (*copy)[idx].get();
                    com_safe_addref(item);
                    ag->added.push_back(item);
                }
                bool ok = (take == 0 || tt_poke_copy(ppItem, ag->added.data(), (size_t)take * sizeof(ITfLangBarItem_ *))) &&
                          (!pcFetched || ctf_poke(pcFetched, take));
                if (!ok) {
                    ag->drain();
                    add_guard.end();
                    delete ag;
                    poke_hr = E_POINTER;
                } else {
                    add_guard.end();
                    delete ag;
                }
            } else if (poke_hr == S_OK && pcFetched && !ctf_poke(pcFetched, take)) {
                poke_hr = E_POINTER;
            }
            drain_combox_vec_elems(*copy);
            copy_guard.end();
        }
        delete copy;
        return poke_hr;
    }

    HRESULT WINAPI AdviseItemsSink(ULONG ulCount, ITfLangBarItemSink_ **ppunk,
                                   const GUID *pguidItem, DWORD *pdwCookie) override
    {
        if (ulCount == 0) return S_OK;
        size_t b1 = 0, b2 = 0, b3 = 0;
        if (!ppunk || !pguidItem || !pdwCookie ||
            __builtin_mul_overflow((size_t)ulCount, sizeof(ITfLangBarItemSink_ *), &b1) ||
            __builtin_mul_overflow((size_t)ulCount, sizeof(GUID), &b2) ||
            __builtin_mul_overflow((size_t)ulCount, sizeof(DWORD), &b3) ||
            !tt_mem_readable(ppunk, b1) || !tt_mem_readable(pguidItem, b2) || !tt_mem_writable(pdwCookie, b3))
            return E_INVALIDARG;
        tt::SelfPin<LangBarItemMgrImpl> self_pin(this);
        struct AdviseBatch {
            LangBarItemMgrImpl *self;
            std::vector<ITfLangBarItemSink_ *> sinks;
            std::vector<GUID> guids;
            std::vector<DWORD> cookies;
            ULONG advised = 0;
            void drain()
            {
                while (advised > 0) {
                    DWORD c = cookies[--advised];
                    self->UnadviseItemSink(c);
                }
            }
            static void cleanup(void *p)
            {
                auto *b = static_cast<AdviseBatch *>(p);
                if (!b) return;
                std::vector<ITfLangBarItemSink_ *>().swap(b->sinks);
                std::vector<GUID>().swap(b->guids);
                if (!tt_unwind_ending) {
                    tt::UnwindUndo rearm(b, cleanup);
                    b->drain();
                    rearm.end();
                }
                delete b;
            }
        };
        auto *batch = new (std::nothrow) AdviseBatch{ this, {}, {}, {}, 0 };
        if (!batch) return E_OUTOFMEMORY;
        if (!tt::try_vec_grow(batch->sinks, (size_t)ulCount) ||
            !tt::try_vec_grow(batch->guids, (size_t)ulCount) ||
            !tt::try_vec_grow(batch->cookies, (size_t)ulCount)) {
            delete batch;
            return E_OUTOFMEMORY;
        }
        batch->sinks.resize((size_t)ulCount);
        batch->guids.resize((size_t)ulCount);
        batch->cookies.assign((size_t)ulCount, TF_INVALID_COOKIE_);
        if (!tt_peek_copy(batch->sinks.data(), ppunk, b1) ||
            !tt_peek_copy(batch->guids.data(), pguidItem, b2)) {
            delete batch;
            return E_INVALIDARG;
        }
        tt::UnwindUndo guard(batch, AdviseBatch::cleanup);
        for (ULONG i = 0; i < ulCount; i++) {
            HRESULT hr = AdviseItemSink(batch->sinks[i], &batch->cookies[i], batch->guids[i]);
            if (hr != S_OK) {
                batch->drain();
                guard.end();
                delete batch;
                return hr;
            }
            batch->advised = i + 1;
        }
        if (!tt_poke_copy(pdwCookie, batch->cookies.data(), b3)) {
            batch->drain();
            guard.end();
            delete batch;
            return E_POINTER;
        }
        guard.end();
        delete batch;
        return S_OK;
    }

    HRESULT WINAPI UnadviseItemsSink(ULONG ulCount, DWORD *pdwCookie) override
    {
        if (ulCount == 0) return S_OK;
        size_t b = 0;
        if (!pdwCookie || __builtin_mul_overflow((size_t)ulCount, sizeof(DWORD), &b) || !tt_mem_readable(pdwCookie, b))
            return E_INVALIDARG;
        tt::SelfPin<LangBarItemMgrImpl> self_pin(this);
        tt::BoxVec<DWORD> cookies;
        if (!cookies.v || !tt::try_vec_grow(*cookies.v, (size_t)ulCount)) return E_OUTOFMEMORY;
        cookies.v->resize((size_t)ulCount);
        if (!tt_peek_copy(cookies.v->data(), pdwCookie, b)) return E_INVALIDARG;
        for (ULONG i = 0; i < ulCount; i++) UnadviseItemSink((*cookies.v)[i]);
        return S_OK;
    }
};

class LangBarMgrImpl final : public tt::Com<LangBarMgrImpl, ITfLangBarMgr_> {
    LONG own_refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    DWORD show_flags_ = 0x00000008u; /* TF_SFT_HIDDEN */
    DWORD next_cookie_ = 1;
    std::vector<std::pair<DWORD, ComBox<ITfLangBarEventSink_>>> sinks_;
    ComBox<ITfLangBarEventSink_> modal_sink_;
    DWORD modal_tid_ = 0;
    DWORD modal_flags_ = 0;

public:
    LangBarMgrImpl() { obj_inc(); }
    ~LangBarMgrImpl()
    {
        for (auto &e : sinks_) (void)e.second.detach();
        (void)modal_sink_.detach();
        pthread_mutex_destroy(&lock_);
        obj_dec();
    }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<LangBarMgrImpl *>(p);
        if (!self) return;
        if (!tt_unwind_ending) {
            tt::UnwindUndo retry(self, destroy);
            while (!self->sinks_.empty()) {
                auto *n = self->sinks_.back().second.detach();
                self->sinks_.pop_back();
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (n) n->release();
            }
            if (auto *n = self->modal_sink_.detach()) {
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                n->release();
            }
            retry.end();
        } else {
            for (auto &e : self->sinks_) (void)e.second.detach();
            (void)self->modal_sink_.detach();
        }
        delete self;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfLangBarMgr_ });
    }

    HRESULT WINAPI AdviseEventSink(ITfLangBarEventSink_ *pSink, HWND hwnd, DWORD dwflags, DWORD *pdwCookie) override
    {
        (void)hwnd; (void)dwflags;
        if (!pSink || !pdwCookie || !tt_mem_writable(pdwCookie, sizeof(DWORD))) return E_INVALIDARG;
        if (!tt_probe_com_iface(pSink, 3, true)) return E_INVALIDARG;
        tt::SelfPin<LangBarMgrImpl> self_pin(this);
        ComBox<ITfLangBarEventSink_> box = retain_com(pSink, 3);
        if (!box) return E_OUTOFMEMORY;
        pthread_mutex_lock(&lock_);
        if (!tt::try_vec_grow(sinks_, sinks_.size() + 1u)) {
            pthread_mutex_unlock(&lock_);
            return E_OUTOFMEMORY;
        }
        DWORD c = next_cookie_++;
        if (c == TF_INVALID_COOKIE_) c = next_cookie_++;
        sinks_.push_back({ c, std::move(box) });
        pthread_mutex_unlock(&lock_);
        if (!ctf_poke(pdwCookie, c)) {
            UnAdviseEventSink(c);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI UnAdviseEventSink(DWORD dwCookie) override
    {
        ComBox<ITfLangBarEventSink_> rel;
        pthread_mutex_lock(&lock_);
        for (auto it = sinks_.begin(); it != sinks_.end(); ++it) {
            if (it->first == dwCookie) { rel = std::move(it->second); sinks_.erase(it); break; }
        }
        pthread_mutex_unlock(&lock_);
        if (!rel) return CONNECT_E_NOCONNECTION_;
        return S_OK;
    }

    HRESULT WINAPI GetThreadMarshalInterface(DWORD dwThreadId, DWORD dwType, const GUID &riid, IUnknown **ppunk) override
    {
        (void)dwThreadId;
        if (!ppunk || !tt_mem_writable(ppunk, sizeof(void *))) return E_INVALIDARG;
        *ppunk = nullptr;
        GUID iid{};
        if (!SinkTable::read_refguid(riid, &iid)) return E_INVALIDARG;
        if (dwType != 0) return E_INVALIDARG;
        if (iid == IID_ITfThreadMgr_ || iid == IID_ITfThreadMgrEx_) {
            return get_or_create_thread_mgr(true, iid, (void **)ppunk);
        }
        LangBarItemMgrImpl *m = new (std::nothrow) LangBarItemMgrImpl();
        if (!m) return E_OUTOFMEMORY;
        HRESULT hr = m->QueryInterface(iid, (void **)ppunk);
        m->Release();
        return hr;
    }

    HRESULT WINAPI GetThreadLangBarItemMgr(DWORD dwThreadId, ITfLangBarItemMgr_ **pplbie, DWORD *pdwThreadid) override
    {
        if (!pplbie || !tt_mem_writable(pplbie, sizeof(void *))) return E_INVALIDARG;
        LangBarItemMgrImpl *m = new (std::nothrow) LangBarItemMgrImpl();
        if (!m) { *pplbie = nullptr; return E_OUTOFMEMORY; }
        *pplbie = m;
        if (pdwThreadid && tt_mem_writable(pdwThreadid, sizeof(DWORD)))
            *pdwThreadid = dwThreadId ? dwThreadId : current_tid();
        return S_OK;
    }

    HRESULT WINAPI GetInputProcessorProfiles(DWORD dwThreadId, ITfInputProcessorProfiles_ **ppaip, DWORD *pdwThreadid) override
    {
        if (!ppaip || !tt_mem_writable(ppaip, sizeof(void *))) return E_INVALIDARG;
        InputProcessorProfilesImpl *p = new (std::nothrow) InputProcessorProfilesImpl();
        if (!p) { *ppaip = nullptr; return E_OUTOFMEMORY; }
        *ppaip = p;
        if (pdwThreadid && tt_mem_writable(pdwThreadid, sizeof(DWORD)))
            *pdwThreadid = dwThreadId ? dwThreadId : current_tid();
        return S_OK;
    }

    HRESULT WINAPI RestoreLastFocus(DWORD *dwThreadId, BOOL fPrev) override
    {
        (void)fPrev;
        if (dwThreadId && tt_mem_writable(dwThreadId, sizeof(DWORD))) *dwThreadId = 0;
        return S_OK;
    }

    HRESULT WINAPI SetModalInput(ITfLangBarEventSink_ *pSink, DWORD dwThreadId, DWORD dwFlags) override
    {
        if (pSink && !tt_probe_com_iface(pSink, 3, true)) return E_INVALIDARG;
        tt::SelfPin<LangBarMgrImpl> self_pin(this);
        ComBox<ITfLangBarEventSink_> box;
        if (pSink) {
            box = retain_com(pSink, 3);
            if (!box) return E_OUTOFMEMORY;
        }
        ComBox<ITfLangBarEventSink_> old;
        pthread_mutex_lock(&lock_);
        old = std::move(modal_sink_);
        modal_sink_ = std::move(box);
        modal_tid_ = dwThreadId;
        modal_flags_ = dwFlags;
        pthread_mutex_unlock(&lock_);
        old.reset();
        return S_OK;
    }

    HRESULT WINAPI ShowFloating(DWORD dwFlags) override
    {
        pthread_mutex_lock(&lock_);
        show_flags_ = dwFlags;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }

    HRESULT WINAPI GetShowFloatingStatus(DWORD *pdwFlags) override
    {
        if (!pdwFlags || !tt_mem_writable(pdwFlags, sizeof(DWORD))) return E_INVALIDARG;
        pthread_mutex_lock(&lock_);
        DWORD flags = show_flags_;
        pthread_mutex_unlock(&lock_);
        *pdwFlags = flags;
        return S_OK;
    }
};

/* ================================================================== Per-HWND InputScope */

struct InputScopeData {
    tt::TryBuf scopes;
    std::vector<std::u16string> phrases;
    std::u16string regexp;
    std::u16string srgs;
    std::u16string xml;
    bool has_regexp = false;
    bool has_srgs = false;
    bool has_xml = false;
};

static pthread_mutex_t g_scope_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<HWND, std::shared_ptr<const InputScopeData>> g_hwnd_scopes;
static size_t g_hwnd_scopes_count = 0;

extern "C" void tt_msctf_window_destroyed(HWND h)
{
    if (!h) return;
    if (__atomic_load_n(&g_hwnd_scopes_count, __ATOMIC_ACQUIRE) != 0) {
        pthread_mutex_lock(&g_scope_lock);
        if (g_hwnd_scopes.erase(h))
            __atomic_store_n(&g_hwnd_scopes_count, g_hwnd_scopes.size(), __ATOMIC_RELEASE);
        pthread_mutex_unlock(&g_scope_lock);
    }

    if (__atomic_load_n(&g_thread_mgrs_count, __ATOMIC_ACQUIRE) == 0) return;
    std::vector<ThreadMgrImpl *> tms;
    {
        tt::ScopedLock lk(g_tm_lock);
        if (!g_thread_mgrs.empty() && tt::try_vec_grow(tms, g_thread_mgrs.size())) {
            for (auto &kv : g_thread_mgrs)
                if (kv.second && kv.second->try_addref()) tms.push_back(kv.second);
        }
    }

    for (ThreadMgrImpl *tm : tms) {
        ComBox<ITfDocumentMgr_> ext = tm->erase_hwnd_focus(h);
        ext.reset();
        tm->Release();
    }
}

class InputScopeImpl final : public tt::Com<InputScopeImpl, ITfInputScope_> {
    std::shared_ptr<const InputScopeData> data_;
    const InputScopeData &d() const
    {
        static const InputScopeData kEmpty{};
        return data_ ? *data_ : kEmpty;
    }
public:
    explicit InputScopeImpl(std::shared_ptr<const InputScopeData> d) : data_(std::move(d)) { obj_inc(); }
    ~InputScopeImpl() { obj_dec(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_ITfInputScope_ });
    }

    HRESULT WINAPI GetInputScopes(DWORD **pprgInputScopes, UINT *pcCount) override
    {
        if (!pprgInputScopes || !tt_mem_writable(pprgInputScopes, sizeof(void *)) ||
            !pcCount || !tt_mem_writable(pcCount, sizeof(UINT)))
            return E_INVALIDARG;
        *pprgInputScopes = nullptr;
        *pcCount = 0;
        const auto &sc = d().scopes;
        size_t cnt = sc.size() / sizeof(DWORD);
        if (cnt == 0) {
            DWORD *arr = (DWORD *)tt_CoTaskMemAlloc(sizeof(DWORD));
            if (!arr) return E_OUTOFMEMORY;
            arr[0] = 0; /* IS_DEFAULT */
            UINT one = 1;
            if (!tt_poke_copy(pcCount, &one, sizeof(one)) ||
                !tt_poke_copy(pprgInputScopes, &arr, sizeof(arr))) {
                tt_CoTaskMemFree(arr);
                return E_POINTER;
            }
            return S_OK;
        }
        size_t bytes = cnt * sizeof(DWORD);
        DWORD *arr = (DWORD *)tt_CoTaskMemAlloc(bytes);
        if (!arr) return E_OUTOFMEMORY;
        memcpy(arr, sc.data(), bytes);
        UINT out_cnt = (UINT)cnt;
        if (!tt_poke_copy(pcCount, &out_cnt, sizeof(out_cnt)) ||
            !tt_poke_copy(pprgInputScopes, &arr, sizeof(arr))) {
            tt_CoTaskMemFree(arr);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI GetPhrase(BSTR **ppbstrPhrases, UINT *pcCount) override
    {
        if (!ppbstrPhrases || !tt_mem_writable(ppbstrPhrases, sizeof(void *)) ||
            !pcCount || !tt_mem_writable(pcCount, sizeof(UINT)))
            return E_INVALIDARG;
        *ppbstrPhrases = nullptr;
        *pcCount = 0;
        const auto &phrases = d().phrases;
        if (phrases.empty()) return S_FALSE;
        size_t bytes = phrases.size() * sizeof(BSTR);
        BSTR *arr = (BSTR *)tt_CoTaskMemAlloc(bytes);
        if (!arr) return E_OUTOFMEMORY;
        memset(arr, 0, bytes);
        for (size_t i = 0; i < phrases.size(); i++) {
            arr[i] = tt_alloc_bstr(phrases[i]);
            if (!arr[i]) {
                for (size_t j = 0; j < i; j++) tt_SysFreeString(arr[j]);
                tt_CoTaskMemFree(arr);
                return E_OUTOFMEMORY;
            }
        }
        UINT out_cnt = (UINT)phrases.size();
        if (!tt_poke_copy(pcCount, &out_cnt, sizeof(out_cnt)) ||
            !tt_poke_copy(ppbstrPhrases, &arr, sizeof(arr))) {
            for (size_t j = 0; j < phrases.size(); j++) tt_SysFreeString(arr[j]);
            tt_CoTaskMemFree(arr);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI GetRegularExpression(BSTR *pbstrRegExp) override
    {
        if (!pbstrRegExp || !tt_mem_writable(pbstrRegExp, sizeof(BSTR))) return E_INVALIDARG;
        *pbstrRegExp = nullptr;
        if (!d().has_regexp) return S_FALSE;
        BSTR b = tt_alloc_bstr(d().regexp);
        if (!b) return E_OUTOFMEMORY;
        if (!tt_poke_copy(pbstrRegExp, &b, sizeof(b))) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI GetSRGS(BSTR *pbstrSRGS) override
    {
        if (!pbstrSRGS || !tt_mem_writable(pbstrSRGS, sizeof(BSTR))) return E_INVALIDARG;
        *pbstrSRGS = nullptr;
        if (!d().has_srgs) return S_FALSE;
        BSTR b = tt_alloc_bstr(d().srgs);
        if (!b) return E_OUTOFMEMORY;
        if (!tt_poke_copy(pbstrSRGS, &b, sizeof(b))) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI GetXML(BSTR *pbstrXML) override
    {
        if (!pbstrXML || !tt_mem_writable(pbstrXML, sizeof(BSTR))) return E_INVALIDARG;
        *pbstrXML = nullptr;
        if (!d().has_xml) return S_FALSE;
        BSTR b = tt_alloc_bstr(d().xml);
        if (!b) return E_OUTOFMEMORY;
        if (!tt_poke_copy(pbstrXML, &b, sizeof(b))) {
            tt_SysFreeString(b);
            return E_POINTER;
        }
        return S_OK;
    }
};

/* ================================================================== COM Factories */

static HRESULT create_thread_mgr(const GUID &iid, void **out) { return get_or_create_thread_mgr(true, iid, out); }

static HRESULT create_input_processor_profiles(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *p = new (std::nothrow) InputProcessorProfilesImpl();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(iid, out);
    p->Release();
    return hr;
}

static HRESULT create_category_mgr(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *p = new (std::nothrow) CategoryMgrImpl();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(iid, out);
    p->Release();
    return hr;
}

static HRESULT create_display_attr_mgr(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *p = new (std::nothrow) DisplayAttributeMgrImpl();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(iid, out);
    p->Release();
    return hr;
}

static HRESULT create_langbar_mgr(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *p = new (std::nothrow) LangBarMgrImpl();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(iid, out);
    p->Release();
    return hr;
}

static HRESULT create_langbar_item_mgr(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *p = new (std::nothrow) LangBarItemMgrImpl();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->QueryInterface(iid, out);
    p->Release();
    return hr;
}

class MsctfClassFactory final : public tt::Com<MsctfClassFactory, IClassFactory_> {
    tt_com_factory fn_;
public:
    explicit MsctfClassFactory(tt_com_factory fn) : fn_(fn) { obj_inc(); }
    ~MsctfClassFactory() { obj_dec(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IClassFactory });
    }
    HRESULT WINAPI CreateInstance(IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        if (outer) return CLASS_E_NOAGGREGATION;
        return fn_(iid, out);
    }
    HRESULT WINAPI LockServer(BOOL lock) override
    {
        if (lock) obj_inc(); else obj_dec();
        return S_OK;
    }
};

/* ================================================================== MlngInfo cache */

static pthread_mutex_t g_mlng_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_mlng_init = false;
static std::vector<HKL_> g_mlng_hkls;

static void refresh_mlng_locked(void)
{
    g_mlng_hkls = query_hkl_list();
    g_mlng_init = true;
}

} // anonymous namespace

/* ================================================================== COM Class Registrations */

TT_COM_CLASS(TF_ThreadMgr,              CLSID_TF_ThreadMgr_,              create_thread_mgr)
TT_COM_CLASS(TF_InputProcessorProfiles, CLSID_TF_InputProcessorProfiles_, create_input_processor_profiles)
TT_COM_CLASS(TF_CategoryMgr,            CLSID_TF_CategoryMgr_,            create_category_mgr)
TT_COM_CLASS(TF_DisplayAttributeMgr,    CLSID_TF_DisplayAttributeMgr_,    create_display_attr_mgr)
TT_COM_CLASS(TF_LangBarMgr,             CLSID_TF_LangBarMgr_,             create_langbar_mgr)
TT_COM_CLASS(TF_LangBarItemMgr,         CLSID_TF_LangBarItemMgr_,         create_langbar_item_mgr)

/* ================================================================== Exported C API */

static HRESULT WINAPI tt_msctf_DllCanUnloadNow(void)
{
    msctf_drain_retired_tms();
    return __atomic_load_n(&g_msctf_live_objects, __ATOMIC_RELAXED) == 0 ? S_OK : S_FALSE;
}

static HRESULT WINAPI tt_msctf_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    msctf_drain_retired_tms();
    if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid || !tt_mem_readable(rclsid, sizeof(GUID)) || !tt_mem_readable(riid, sizeof(GUID)))
        return E_INVALIDARG;

    tt_com_factory fn = nullptr;
    if (*rclsid == CLSID_TF_ThreadMgr_)                   fn = create_thread_mgr;
    else if (*rclsid == CLSID_TF_InputProcessorProfiles_) fn = create_input_processor_profiles;
    else if (*rclsid == CLSID_TF_CategoryMgr_)            fn = create_category_mgr;
    else if (*rclsid == CLSID_TF_DisplayAttributeMgr_)    fn = create_display_attr_mgr;
    else if (*rclsid == CLSID_TF_LangBarMgr_)             fn = create_langbar_mgr;
    else if (*rclsid == CLSID_TF_LangBarItemMgr_)         fn = create_langbar_item_mgr;
    else return CLASS_E_CLASSNOTAVAILABLE_;

    MsctfClassFactory *cf = new (std::nothrow) MsctfClassFactory(fn);
    if (!cf) return E_OUTOFMEMORY;
    HRESULT hr = cf->QueryInterface(*riid, ppv);
    cf->Release();
    return hr;
}

static HRESULT WINAPI tt_msctf_DllRegisterServer(void) { return S_OK; }
static HRESULT WINAPI tt_msctf_DllUnregisterServer(void) { return S_OK; }

static HRESULT WINAPI tt_TF_CreateThreadMgr(ITfThreadMgr_ **pptim)
{
    HRESULT hr = get_or_create_thread_mgr(true, IID_ITfThreadMgr_, (void **)pptim);
    if (hr == S_OK) tt_set_last_error(ERROR_SUCCESS);
    return hr;
}

static HRESULT WINAPI tt_TF_GetThreadMgr(ITfThreadMgr_ **pptim)
{
    if (!pptim || !tt_mem_writable(pptim, sizeof(void *))) {
        tt_set_last_error(ERROR_SUCCESS);
        return E_INVALIDARG;
    }
    HRESULT hr = get_or_create_thread_mgr(false, IID_ITfThreadMgr_, (void **)pptim);
    if (hr == S_OK) tt_set_last_error(ERROR_SUCCESS);
    return hr;
}

static HRESULT WINAPI tt_TF_CreateInputProcessorProfiles(ITfInputProcessorProfiles_ **ppipr)
{
    if (!ppipr || !tt_mem_writable(ppipr, sizeof(void *))) return E_INVALIDARG;
    HRESULT hr = create_input_processor_profiles(IID_ITfInputProcessorProfiles_, (void **)ppipr);
    if (hr == S_OK) tt_set_last_error(ERROR_SUCCESS);
    return hr;
}

static HRESULT WINAPI tt_TF_CreateCategoryMgr(ITfCategoryMgr_ **ppcat)
{
    return create_category_mgr(IID_ITfCategoryMgr_, (void **)ppcat);
}

static HRESULT WINAPI tt_TF_CreateDisplayAttributeMgr(ITfDisplayAttributeMgr_ **ppdam)
{
    return create_display_attr_mgr(IID_ITfDisplayAttributeMgr_, (void **)ppdam);
}

static HRESULT WINAPI tt_TF_CreateLangBarMgr(ITfLangBarMgr_ **pppbm)
{
    if (!pppbm || !tt_mem_writable(pppbm, sizeof(void *))) return E_INVALIDARG;
    HRESULT hr = create_langbar_mgr(IID_ITfLangBarMgr_, (void **)pppbm);
    if (hr == S_OK) tt_set_last_error(ERROR_SUCCESS);
    return hr;
}

static HRESULT WINAPI tt_TF_CreateLangBarItemMgr(ITfLangBarItemMgr_ **pplbim)
{
    if (!pplbim || !tt_mem_writable(pplbim, sizeof(void *))) return E_INVALIDARG;
    HRESULT hr = create_langbar_item_mgr(IID_ITfLangBarItemMgr_, (void **)pplbim);
    if (hr == S_OK) tt_set_last_error(ERROR_SUCCESS);
    return hr;
}

static HRESULT WINAPI tt_TF_GetGlobalCompartment(ITfCompartmentMgr_ **ppcomp)
{
    msctf_drain_retired_tms();
    if (!ppcomp || !tt_mem_writable(ppcomp, sizeof(void *))) return E_INVALIDARG;
    CompartmentMgrImpl *m = get_global_comp_mgr();
    if (!m) { *ppcomp = nullptr; return E_OUTOFMEMORY; }
    *ppcomp = m;
    return S_OK;
}

static HANDLE WINAPI tt_TF_CreateCicLoadMutex(BOOL *pfWinLogon)
{
    if (pfWinLogon && tt_mem_writable(pfWinLogon, sizeof(BOOL))) *pfWinLogon = FALSE;
    auto fn = (HANDLE (WINAPI *)(void *, BOOL, LPCWSTR))MSCTF_CACHED_BUILTIN("kernel32", "CreateMutexW");
    return fn ? fn(nullptr, FALSE, nullptr) : nullptr;
}

static bool msctf_is_window(HWND hwnd)
{
    if (!hwnd) return false;
    static void *s_isw;
    auto fn = (BOOL (WINAPI *)(HWND))tt_cached_builtin(&s_isw, "user32", "IsWindow");
    return fn ? fn(hwnd) != 0 : true;
}

static HRESULT WINAPI tt_SetInputScope(HWND hwnd, DWORD inputscope)
{
    if (!msctf_is_window(hwnd)) {
        tt_set_last_error(1400u /* ERROR_INVALID_WINDOW_HANDLE */);
        return E_INVALIDARG;
    }
    auto d = tt::try_make_shared<InputScopeData>();
    if (!d || !d->scopes.append(&inputscope, sizeof inputscope)) return E_OUTOFMEMORY;
    pthread_mutex_lock(&g_scope_lock);
    if (g_hwnd_scopes.find(hwnd) == g_hwnd_scopes.end() && !tt::try_hash_insert_probe(g_hwnd_scopes)) {
        pthread_mutex_unlock(&g_scope_lock);
        return E_OUTOFMEMORY;
    }
    g_hwnd_scopes[hwnd] = std::move(d);
    __atomic_store_n(&g_hwnd_scopes_count, g_hwnd_scopes.size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_scope_lock);
    return S_OK;
}

static HRESULT WINAPI tt_SetInputScopes(HWND hwnd, const DWORD *pInputScopes, UINT cInputScopes,
                                        WCHAR **ppszPhraseList, UINT cPhrases,
                                        WCHAR *pszRegExp, WCHAR *pszSRGS)
{
    if (!msctf_is_window(hwnd)) {
        tt_set_last_error(1400u /* ERROR_INVALID_WINDOW_HANDLE */);
        return E_INVALIDARG;
    }
    auto d = tt::try_make_shared<InputScopeData>();
    if (!d) return E_OUTOFMEMORY;
    if (cInputScopes > 0) {
        size_t bytes = 0;
        if (!pInputScopes || __builtin_mul_overflow((size_t)cInputScopes, sizeof(DWORD), &bytes) ||
            !tt_mem_readable(pInputScopes, bytes))
            return E_INVALIDARG;
        DWORD chunk[512];
        UINT off = 0;
        while (off < cInputScopes) {
            UINT take = (cInputScopes - off) < 512u ? (cInputScopes - off) : 512u;
            if (!tt_peek_copy(chunk, pInputScopes + off, (size_t)take * sizeof(DWORD))) return E_INVALIDARG;
            if (!d->scopes.append(chunk, (size_t)take * sizeof(DWORD))) return E_OUTOFMEMORY;
            off += take;
        }
    }
    if (cPhrases > 0) {
        size_t bytes = 0;
        if (!ppszPhraseList || __builtin_mul_overflow((size_t)cPhrases, sizeof(WCHAR *), &bytes) ||
            !tt_mem_readable(ppszPhraseList, bytes))
            return E_INVALIDARG;
    }

    for (UINT i = 0; i < cPhrases; i++) {
        const WCHAR *phrase = nullptr;
        if (!tt_peek_copy(&phrase, ppszPhraseList + i, sizeof phrase)) return E_INVALIDARG;
        if (!phrase) continue;
        std::u16string ps;
        HRESULT chr = ctf_copy_guest_wstr_z(phrase, ps);
        if (chr < 0) return chr;
        d->phrases.push_back(std::move(ps));
    }
    if (pszRegExp) {
        HRESULT chr = ctf_copy_guest_wstr_z(pszRegExp, d->regexp);
        if (chr < 0) return chr;
        d->has_regexp = true;
    }
    if (pszSRGS) {
        HRESULT chr = ctf_copy_guest_wstr_z(pszSRGS, d->srgs);
        if (chr < 0) return chr;
        d->has_srgs = true;
    }

    pthread_mutex_lock(&g_scope_lock);
    if (g_hwnd_scopes.find(hwnd) == g_hwnd_scopes.end() && !tt::try_hash_insert_probe(g_hwnd_scopes)) {
        pthread_mutex_unlock(&g_scope_lock);
        return E_OUTOFMEMORY;
    }
    g_hwnd_scopes[hwnd] = std::move(d);
    __atomic_store_n(&g_hwnd_scopes_count, g_hwnd_scopes.size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_scope_lock);
    return S_OK;
}

static HRESULT WINAPI tt_SetInputScopeXML(HWND hwnd, WCHAR *pszXML)
{
    if (!msctf_is_window(hwnd)) {
        tt_set_last_error(1400u /* ERROR_INVALID_WINDOW_HANDLE */);
        return E_INVALIDARG;
    }
    auto d = tt::try_make_shared<InputScopeData>();
    if (!d) return E_OUTOFMEMORY;
    if (pszXML) {
        HRESULT chr = ctf_copy_guest_wstr_z(pszXML, d->xml);
        if (chr < 0) return chr;
        d->has_xml = true;
    }
    pthread_mutex_lock(&g_scope_lock);
    if (g_hwnd_scopes.find(hwnd) == g_hwnd_scopes.end() && !tt::try_hash_insert_probe(g_hwnd_scopes)) {
        pthread_mutex_unlock(&g_scope_lock);
        return E_OUTOFMEMORY;
    }
    g_hwnd_scopes[hwnd] = std::move(d);
    __atomic_store_n(&g_hwnd_scopes_count, g_hwnd_scopes.size(), __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_scope_lock);
    return S_OK;
}

static HRESULT WINAPI tt_TF_GetInputScope(HWND hwnd, ITfInputScope_ **ppInputScope)
{
    ITfInputScope_ *zero = nullptr;
    if (!ppInputScope || !tt_poke_copy(ppInputScope, &zero, sizeof zero)) return E_INVALIDARG;
    if (!hwnd) return E_INVALIDARG;

    std::shared_ptr<const InputScopeData> d;
    pthread_mutex_lock(&g_scope_lock);
    auto it = g_hwnd_scopes.find(hwnd);
    if (it != g_hwnd_scopes.end()) d = it->second;
    pthread_mutex_unlock(&g_scope_lock);

    InputScopeImpl *obj = new (std::nothrow) InputScopeImpl(std::move(d));
    if (!obj) return E_OUTOFMEMORY;
    ITfInputScope_ *out = obj;
    if (!tt_poke_copy(ppInputScope, &out, sizeof out)) {
        obj->Release();
        return E_INVALIDARG;
    }
    return S_OK;
}

static HRESULT WINAPI tt_TF_InitMlngInfo(void)
{
    pthread_mutex_lock(&g_mlng_lock);
    refresh_mlng_locked();
    pthread_mutex_unlock(&g_mlng_lock);
    return S_OK;
}

static UINT WINAPI tt_TF_MlngInfoCount(void)
{
    pthread_mutex_lock(&g_mlng_lock);
    if (!g_mlng_init) refresh_mlng_locked();
    UINT n = (UINT)g_mlng_hkls.size();
    pthread_mutex_unlock(&g_mlng_lock);
    return n;
}

static BOOL WINAPI tt_TF_GetMlngHKL(UINT iIndex, HKL_ *phkl, WCHAR *pszDesc, UINT cchDesc)
{
    pthread_mutex_lock(&g_mlng_lock);
    if (!g_mlng_init) refresh_mlng_locked();
    if (iIndex >= g_mlng_hkls.size()) {
        pthread_mutex_unlock(&g_mlng_lock);
        return FALSE;
    }
    HKL_ h = g_mlng_hkls[iIndex];
    pthread_mutex_unlock(&g_mlng_lock);

    if (phkl && !tt_poke_copy(phkl, &h, sizeof h)) return FALSE;
    if (pszDesc && cchDesc > 0) {
        static const WCHAR def_desc[] = { 'E','n','g','l','i','s','h',' ','(','U','S',')', 0 };
        size_t n = std::min((size_t)cchDesc - 1, (size_t)12);
        WCHAR buf[13];
        if (n) memcpy(buf, def_desc, n * sizeof(WCHAR));
        buf[n] = 0;
        if (!tt_poke_copy(pszDesc, buf, (n + 1) * sizeof(WCHAR))) return FALSE;
    }
    return TRUE;
}

static INT WINAPI tt_TF_GetMlngIconIndex(UINT iIndex)
{
    pthread_mutex_lock(&g_mlng_lock);
    if (!g_mlng_init) refresh_mlng_locked();
    bool ok = iIndex < g_mlng_hkls.size();
    pthread_mutex_unlock(&g_mlng_lock);
    return ok ? 0 : -1;
}

static HRESULT WINAPI tt_TF_InvalidAssemblyListCache(void) { return S_OK; }
static HRESULT WINAPI tt_TF_InvalidAssemblyListCacheIfExist(void) { return S_OK; }
static BOOL WINAPI tt_TF_IsCtfmonRunning(void) { return FALSE; }
static pthread_mutex_t g_marshal_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<DWORD, uint32_t> g_marshal_depth;

static int32_t g_cuas_disabled = 0;

typedef BOOL (WINAPI *peek_message_w_fn)(MSG_ *, HWND, UINT, UINT, UINT);
typedef DWORD (WINAPI *wait_for_input_idle_fn)(HANDLE, DWORD);
typedef HANDLE (WINAPI *open_thread_fn)(DWORD, BOOL, DWORD);
typedef BOOL (WINAPI *get_exit_code_thread_fn)(HANDLE, DWORD *);
typedef BOOL (WINAPI *close_handle_fn)(HANDLE);
typedef HICON (WINAPI *create_icon_fn)(HINSTANCE, int, int, BYTE, BYTE, const BYTE *, const BYTE *);
typedef LONG (WINAPI *reg_open_key_a_fn)(HANDLE, LPCSTR, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *reg_query_value_a_fn)(HANDLE, LPCSTR, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *reg_close_key_fn)(HANDLE);

static DWORD WINAPI tt_TF_CheckThreadInputIdle(DWORD dwThreadId, DWORD dwMilliseconds)
{
    static void *pm_s, *wfi_s, *ot_s, *gec_s, *ch_s;
    auto pm  = (peek_message_w_fn)tt_cached_builtin(&pm_s, "user32", "PeekMessageW");
    auto wfi = (wait_for_input_idle_fn)tt_cached_builtin(&wfi_s, "user32", "WaitForInputIdle");
    auto ot  = (open_thread_fn)tt_cached_builtin(&ot_s, "kernel32", "OpenThread");
    auto gec = (get_exit_code_thread_fn)tt_cached_builtin(&gec_s, "kernel32", "GetExitCodeThread");
    auto ch  = (close_handle_fn)tt_cached_builtin(&ch_s, "kernel32", "CloseHandle");

    DWORD self = current_tid();
    DWORD tid = dwThreadId ? dwThreadId : self;
    if (tid == self) {
        MSG_ msg {};
        BOOL has_msg = pm ? pm(&msg, nullptr, 0, 0, 0 /* PM_NOREMOVE */) : FALSE;
        if (!has_msg) return 0;                  /* queue is idle (preserves queue status bits) */
        if (dwMilliseconds == 0) return 258;     /* WAIT_TIMEOUT */
        DWORD r = wfi ? wfi((HANDLE)(intptr_t)-1, dwMilliseconds) : 0;
        return r == 0 ? 0 : 258;
    }

    if (!ot || !ch) return 0xFFFFFFFFu;
    HANDLE hThread = ot(0x1000 /* THREAD_QUERY_LIMITED_INFORMATION */, FALSE, tid);
    if (!hThread) return 0xFFFFFFFFu;   /* WAIT_FAILED: invalid or unknown thread ID */
    DWORD code = 259; /* STILL_ACTIVE */
    if (gec) gec(hThread, &code);
    ch(hThread);
    if (code != 259) return 0;   /* terminated thread has no pending input */
    DWORD r = wfi ? wfi((HANDLE)(intptr_t)-1, dwMilliseconds) : 0;
    if (r == 0) return 0;
    if (r == 258) return 258;
    return 0xFFFFFFFFu;
}

static BOOL WINAPI tt_TF_GetThreadFlags(DWORD dwThreadId, DWORD *pdwFlags1,
                                        DWORD *pdwFlags2, DWORD *pdwFlags3)
{
    DWORD tid = dwThreadId ? dwThreadId : current_tid();
    DWORD f1 = 0;
    ThreadMgrImpl *tm = nullptr;
    {
        tt::ScopedLock lk(g_tm_lock);
        auto it = g_thread_mgrs.find(tid);
        if (it != g_thread_mgrs.end() && it->second->try_addref()) tm = it->second;
    }
    if (tm) {
        f1 = tm->get_active_flags_snapshot();
        tm->Release();
    }
    if (pdwFlags1 && tt_mem_writable(pdwFlags1, sizeof(DWORD))) *pdwFlags1 = f1;
    if (pdwFlags2 && tt_mem_writable(pdwFlags2, sizeof(DWORD))) *pdwFlags2 = 0;
    if (pdwFlags3 && tt_mem_writable(pdwFlags3, sizeof(DWORD))) *pdwFlags3 = 0;
    return TRUE;
}

static BOOL WINAPI tt_TF_IsInMarshaling(DWORD dwThreadId)
{
    DWORD tid = dwThreadId ? dwThreadId : current_tid();
    pthread_mutex_lock(&g_marshal_lock);
    auto it = g_marshal_depth.find(tid);
    bool in_marshal = (it != g_marshal_depth.end() && it->second > 0);
    pthread_mutex_unlock(&g_marshal_lock);
    return in_marshal ? TRUE : FALSE;
}

static BOOL WINAPI tt_TF_InitSystem(DWORD dwFlags) { (void)dwFlags; return TRUE; }
static BOOL WINAPI tt_TF_DllDetachInOther(void) { return TRUE; }

static HRESULT WINAPI tt_TF_ClearLangBarAddIns(const GUID *rclsid)
{
    if (!rclsid || !tt_mem_readable(rclsid, sizeof(GUID))) return E_INVALIDARG;
    GUID target = *rclsid;
    struct MgrGuard {
        std::vector<LangBarItemMgrImpl *> v;
        size_t idx = 0;
        void drain()
        {
            while (idx < v.size()) {
                LangBarItemMgrImpl *m = v[idx++];
                m->Release();
            }
        }
        static void cleanup(void *p)
        {
            auto *g = static_cast<MgrGuard *>(p);
            if (!g) return;
            if (!tt_unwind_ending) {
                tt::UnwindUndo rearm(g, cleanup);
                g->drain();
                rearm.end();
            }
            delete g;
        }
    };
    auto *mg = new (std::nothrow) MgrGuard();
    if (!mg) return E_OUTOFMEMORY;
    pthread_mutex_lock(&g_langbar_mgrs_lock);
    if (!g_langbar_mgrs.empty() && !tt::try_vec_grow(mg->v, g_langbar_mgrs.size())) {
        pthread_mutex_unlock(&g_langbar_mgrs_lock);
        delete mg;
        return E_OUTOFMEMORY;
    }
    for (auto *m : g_langbar_mgrs) {
        if (m && m->try_addref()) mg->v.push_back(m);
    }
    pthread_mutex_unlock(&g_langbar_mgrs_lock);
    tt::UnwindUndo guard(mg, MgrGuard::cleanup);
    while (mg->idx < mg->v.size()) {
        LangBarItemMgrImpl *m = mg->v[mg->idx];
        m->clear_addins_for_clsid(target);
        mg->idx++;
        m->Release();
    }
    guard.end();
    delete mg;
    return S_OK;
}

static BOOL WINAPI tt_TF_CUASAppFix(LPCSTR pszApp)
{
    size_t len = 0;
    if (!pszApp || !tt_peek_len(pszApp, &len) || len == 0) return FALSE;
    std::string app;
    if (!tt::try_str_reset_resize(app, len)) return FALSE;
    if (!tt_peek_copy(app.data(), pszApp, len)) return FALSE;
    size_t nul = app.find('\0');
    if (nul != std::string::npos) app.resize(nul);
    if (app.empty()) return FALSE;
    for (char &c : app) {
        if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    }

    if (app == "disablecicero" || app == "disablecuas") {
        __atomic_store_n(&g_cuas_disabled, 1, __ATOMIC_RELEASE);
        return TRUE;
    }
    if (app == "enablecicero" || app == "enablecuas") {
        __atomic_store_n(&g_cuas_disabled, 0, __ATOMIC_RELEASE);
        return TRUE;
    }

    bool applied = false;
    static void *ro_s, *rq_s, *rc_s;
    auto ro = (reg_open_key_a_fn)tt_cached_builtin(&ro_s, "advapi32", "RegOpenKeyExA");
    auto rq = (reg_query_value_a_fn)tt_cached_builtin(&rq_s, "advapi32", "RegQueryValueExA");
    auto rc = (reg_close_key_fn)tt_cached_builtin(&rc_s, "advapi32", "RegCloseKey");
    if (ro && rq && rc) {
        HANDLE hk = nullptr;
        if (ro((HANDLE)(uintptr_t)0x80000001u /* HKEY_CURRENT_USER */, "Software\\Microsoft\\CTF\\CUAS", 0, 0x20019 /* KEY_READ */, &hk) == 0 && hk) {
            DWORD type = 0, val = 0, cb = sizeof(val);
            if (rq(hk, app.c_str(), nullptr, &type, (BYTE *)&val, &cb) == 0 && type == 4 /* REG_DWORD */ && val != 0)
                applied = true;
            rc(hk);
        }
    }

    return applied ? TRUE : FALSE;
}

static HANDLE WINAPI tt_TF_GetLangIcon(LANGID langid, WCHAR *pszDesc, UINT cchDesc)
{
    (void)langid;
    if (pszDesc && cchDesc > 0 && tt_mem_writable(pszDesc, sizeof(WCHAR)))
        pszDesc[0] = 0;
    return nullptr;
}

static HICON WINAPI tt_TF_InatExtractIcon(HKL_ hkl)
{
    uintptr_t hv = (uintptr_t)hkl;
    uint16_t langid = (uint16_t)(hv & 0xFFFFu);
    if (hv == 0 || hv == (uintptr_t)-1 || langid == 0 || langid == 0xFFFFu)
        return nullptr;

    static void *ci_s;
    auto ci = (create_icon_fn)tt_cached_builtin(&ci_s, "user32", "CreateIcon");
    if (!ci) return nullptr;

    /* 16x16 1bpp monochrome language badge icon (2 bytes per row, 16 rows = 32 bytes each). */
    BYTE and_mask[32];
    BYTE xor_mask[32];
    memset(and_mask, 0x00, sizeof(and_mask));   /* opaque 16x16 badge */
    memset(xor_mask, 0x00, sizeof(xor_mask));
    /* Draw a 1px white border and a deterministic inner glyph pattern derived from langid. */
    xor_mask[0] = 0xFF; xor_mask[1] = 0xFF;
    xor_mask[30] = 0xFF; xor_mask[31] = 0xFF;
    for (int row = 1; row < 15; row++) {
        uint16_t bits = 0x8001u;
        if (row >= 4 && row <= 11) {
            uint16_t pattern = (uint16_t)((langid >> ((row - 4) % 8)) & 0xFFu);
            bits |= (uint16_t)((pattern & 0x0FF0u) | 0x0420u);
        }
        xor_mask[row * 2] = (BYTE)(bits >> 8);
        xor_mask[row * 2 + 1] = (BYTE)(bits & 0xFFu);
    }
    return ci(nullptr, 16, 16, 1, 1, and_mask, xor_mask);
}
/* Bridge helpers for imm32!CtfImmGetGuidAtom & imm32!CtfImmIsGuidMapEnable. */
extern "C" DWORD tt_msctf_guid_atom_for_attr(BYTE attr)
{
    /* Deterministic display-attribute GUID per IMM ATTR_* value (0..255), registered in the live category manager. */
    GUID g = { 0x628A5B00u + (DWORD)attr, 0x3F4Eu, 0x4C21u, { 0x9Au, 0x10u, 0x54u, 0x53u, 0x46u, 0x49u, 0x4Du, attr } };
    return tf_register_guid_atom(g);
}
extern "C" bool tt_msctf_has_active_thread_mgr(void)
{
    if (__atomic_load_n(&g_thread_mgrs_count, __ATOMIC_ACQUIRE) == 0) return false;
    DWORD tid = current_tid();
    ThreadMgrImpl *tm = nullptr;
    {
        tt::ScopedLock lk(g_tm_lock);
        auto it = g_thread_mgrs.find(tid);
        if (it != g_thread_mgrs.end() && it->second->try_addref()) tm = it->second;
    }
    if (!tm) return false;
    bool act = tm->is_activated();
    tm->Release();
    return act;
}

static HRESULT WINAPI tt_TF_RunInputCPL(void)
{
    /* Headless/sandbox-safe CPL entry: ensure current layout/profile tables are initialized without spawning UI. */
    (void)current_hkl();
    return S_OK;
}

/* External-linkage TSF <-> Wayland/IMM bridge functions (declared in src/tsf_ime_bridge.h). */

static ThreadMgrImpl *msctf_retain_thread_mgr(DWORD tid)
{
    if (__atomic_load_n(&g_thread_mgrs_count, __ATOMIC_ACQUIRE) == 0) return nullptr;
    ThreadMgrImpl *tm = nullptr;
    {
        tt::ScopedLock lk(g_tm_lock);
        auto it = g_thread_mgrs.find(tid);
        if (it != g_thread_mgrs.end() && it->second->try_addref()) tm = it->second;
    }
    return tm;
}

static DWORD msctf_hwnd_tid(HWND h)
{
    if (h) {
        if (tt_window *w = tt_window_get(h); w && w->thread)
            return tt_win_id(w->thread->tid);
    }
    return current_tid();
}

bool tt_msctf_has_focus_doc(HWND h)
{
    if (!h) return false;
    ThreadMgrImpl *tm = msctf_retain_thread_mgr(msctf_hwnd_tid(h));
    if (!tm) return false;
    ContextImpl *ctx = tm->get_focus_ctx_impl(h);
    tm->Release();
    if (!ctx) return false;
    bool has = ctx->has_advised_text_store();
    ctx->Release();
    return has;
}

void tt_msctf_focus_changed(HWND old_focus, HWND new_focus)
{
    if (__atomic_load_n(&g_thread_mgrs_count, __ATOMIC_ACQUIRE) == 0) return;
    ThreadMgrImpl *tm = msctf_retain_thread_mgr(current_tid());
    if (!tm) return;
    tt::UnwindUndo tm_guard(tm, [](void *p) { static_cast<ThreadMgrImpl *>(p)->Release(); });
    typedef HWND (WINAPI *gf_t)(void);
    HWND cur_focus = nullptr;
    if (auto gf = (gf_t)MSCTF_CACHED_BUILTIN("user32", "GetFocus")) cur_focus = gf();
    /* When activation_run passes new_focus == NULL after WM_ACTIVATE redirected focus to another live
     * window on this thread, cancel only old_focus's own doc and do not wipe cur_focus's TSF focus. */
    bool redirected = (!new_focus && cur_focus && cur_focus != old_focus);
    if (old_focus && old_focus != new_focus) {
        ContextImpl *ctx = nullptr;
        if (redirected) {
            ITfDocumentMgr_ *old_dm = nullptr;
            if (tm->lookup_hwnd_focus(old_focus, &old_dm)) {
                tt::UnwindUndo odg(old_dm, [](void *p) { com_safe_release(static_cast<ITfDocumentMgr_ *>(p)); });
                if (old_dm && old_dm != tm->current_focus_raw()) {
                    if (DocumentMgrImpl *dm = tm->find_owned_dm(old_dm)) {
                        ctx = dm->get_top_ctx_impl();
                        dm->Release();
                    }
                }
                odg.end();
                com_safe_release(old_dm);
            }
        } else {
            ctx = tm->get_focus_ctx_impl(old_focus);
        }
        if (ctx) {
            tt::UnwindUndo cg(ctx, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
            ctx->cancel_wayland_composition();
            cg.end();
            ctx->Release();
        }
    }
    if (!redirected && tm->has_any_hwnd_focus()) {
        ITfDocumentMgr_ *target = nullptr;
        if (new_focus) tm->lookup_hwnd_focus(new_focus, &target);
        tt::UnwindUndo tg(target, [](void *p) { com_safe_release(static_cast<ITfDocumentMgr_ *>(p)); });
        if (tm->current_focus_raw() != target) tm->SetFocus(target);
        tg.end();
        com_safe_release(target);
    }
    tm_guard.end();
    tm->Release();
}

bool tt_msctf_on_text_input(HWND h, const char16_t *preedit, int cbegin, int cend,
                            const char16_t *commit, unsigned del_before, unsigned del_after)
{
    if (!h) return false;
    ThreadMgrImpl *tm = msctf_retain_thread_mgr(current_tid());
    if (!tm) return false;
    tt::UnwindUndo tm_guard(tm, [](void *p) { static_cast<ThreadMgrImpl *>(p)->Release(); });
    ContextImpl *ctx = tm->get_focus_ctx_impl(h);
    if (!ctx) {
        tm_guard.end();
        tm->Release();
        return false;
    }
    tt::UnwindUndo cg(ctx, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
    bool handled = false;
    if (ctx->has_advised_text_store()) {
        ContextImpl::PendingImeEdit ev;
        ev.preedit = preedit ? preedit : u"";
        ev.commit = commit ? commit : u"";
        ev.cbegin = cbegin;
        ev.cend = cend;
        ev.del_before = del_before;
        ev.del_after = del_after;
        handled = ctx->enqueue_wayland_ime_edit(std::move(ev));
    }
    cg.end();
    ctx->Release();
    tm_guard.end();
    tm->Release();
    return handled;
}

bool tt_msctf_get_cursor_rect(HWND h, RECT *screen_rc)
{
    if (!h || !screen_rc) return false;
    DWORD htid = msctf_hwnd_tid(h);
    ThreadMgrImpl *tm = msctf_retain_thread_mgr(htid);
    if (!tm) return false;
    tt::UnwindUndo tm_guard(tm, [](void *p) { static_cast<ThreadMgrImpl *>(p)->Release(); });
    ContextImpl *ctx = tm->get_focus_ctx_impl(h);
    if (!ctx) {
        tm_guard.end();
        tm->Release();
        return false;
    }
    tt::UnwindUndo cg(ctx, [](void *p) { static_cast<ContextImpl *>(p)->Release(); });
    /* Never invoke another thread's STA ITextStoreACP::RequestLock cross-thread; fall back to cached rect. */
    bool ok = ctx->query_cursor_rect(screen_rc, htid == current_tid());
    cg.end();
    ctx->Release();
    tm_guard.end();
    tm->Release();
    return ok;
}

TT_EXPORTS("msctf", msctf,
    { "DllCanUnloadNow",    (void *)tt_msctf_DllCanUnloadNow },
    { "DllGetClassObject",  (void *)tt_msctf_DllGetClassObject },
    { "DllRegisterServer",  (void *)tt_msctf_DllRegisterServer },
    { "DllUnregisterServer",(void *)tt_msctf_DllUnregisterServer },
    TT_X(SetInputScope),
    TT_X(SetInputScopeXML),
    TT_X(SetInputScopes),
    TT_X(TF_CUASAppFix),
    TT_X(TF_CheckThreadInputIdle),
    TT_X(TF_ClearLangBarAddIns),
    TT_X(TF_CreateCategoryMgr),
    TT_X(TF_CreateCicLoadMutex),
    TT_X(TF_CreateDisplayAttributeMgr),
    TT_X(TF_CreateInputProcessorProfiles),
    TT_X(TF_CreateLangBarItemMgr),
    TT_X(TF_CreateLangBarMgr),
    TT_X(TF_CreateThreadMgr),
    TT_X(TF_DllDetachInOther),
    TT_X(TF_GetGlobalCompartment),
    TT_X(TF_GetInputScope),
    TT_X(TF_GetLangIcon),
    TT_X(TF_GetMlngHKL),
    TT_X(TF_GetMlngIconIndex),
    TT_X(TF_GetThreadFlags),
    TT_X(TF_GetThreadMgr),
    TT_X(TF_InatExtractIcon),
    TT_X(TF_InitMlngInfo),
    TT_X(TF_InitSystem),
    TT_X(TF_InvalidAssemblyListCache),
    TT_X(TF_InvalidAssemblyListCacheIfExist),
    TT_X(TF_IsCtfmonRunning),
    TT_X(TF_IsInMarshaling),
    TT_X(TF_MlngInfoCount),
    TT_X(TF_RunInputCPL))
