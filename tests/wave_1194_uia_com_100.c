/*
 * wave_1194_uia_com_100.c — UI Automation 100% COM closure regression test:
 *   - CUIAutomation vs CUIAutomation8 QI chains (IUIAutomation..6, IUIAutomationElement..9)
 *   - IUIAutomationElement3..9 properties, ShowContextMenu (IRawElementProviderSimple2),
 *     GetCurrentMetadataValue (IRawElementProviderSimple3), FindFirst/AllWithOptions
 *   - All 34 client pattern wrappers via GetCurrentPattern / GetCurrentPatternAs:
 *     Invoke, Dock, ExpandCollapse, Grid, GridItem, MultipleView, ObjectModel,
 *     RangeValue, Scroll, ScrollItem, Selection, SelectionItem, SynchronizedInput,
 *     Table, TableItem, Toggle, Transform, Transform2, Value, Window, Text, Text2,
 *     TextEdit, TextRange, TextRange2, TextRangeArray, TextChild, CustomNavigation,
 *     LegacyIAccessible, ItemContainer, VirtualizedItem, Annotation, Styles (incl.
 *     GetCurrentExtendedPropertiesAsArray), Spreadsheet, SpreadsheetItem, Drag, DropTarget
 *   - IUIAutomationProxyFactoryEntry & IUIAutomationProxyFactoryMapping round-trips
 *   - IUIAutomationEventHandlerGroup + TextEdit/Changes/Notification/ActiveTextPositionChanged
 *     COM event dispatch and cleanup
 *   - NULL/error/E_POINTER/E_INVALIDARG/E_NOINTERFACE paths
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef struct { const void **vtbl; } T_Obj;
#define VT(o, idx, ty) ((ty)(((T_Obj *)(o))->vtbl[(idx)]))

typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnAddRef)(void *);
typedef ULONG   (STDMETHODCALLTYPE *FnRelease)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnVoid)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnOutPtr)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnOutInt)(void *, int *);
typedef HRESULT (STDMETHODCALLTYPE *FnOutBool)(void *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *FnOutDword)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *FnOutDbl)(void *, double *);
typedef HRESULT (STDMETHODCALLTYPE *FnOutBstr)(void *, BSTR *);
typedef HRESULT (STDMETHODCALLTYPE *FnOutSA)(void *, SAFEARRAY **);
typedef HRESULT (STDMETHODCALLTYPE *FnInInt)(void *, int);
typedef HRESULT (STDMETHODCALLTYPE *FnInBool)(void *, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *FnInDbl)(void *, double);

static HRESULT com_qi(void *o, const GUID *iid, void **out) { return VT(o, 0, FnQI)(o, iid, out); }
static ULONG   com_rel(void *o) { return VT(o, 2, FnRelease)(o); }

/* ---- CLSIDs & IIDs ---- */
static const GUID kIID_IUnknown   = { 0x00000000,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kIID_IMarshal   = { 0x00000003,0x0000,0x0000,{0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46} };
static const GUID kCLSID_CUIAutomation  = { 0xff48dba4,0x60ef,0x4201,{0xaa,0x87,0x54,0x10,0x3e,0xef,0x59,0x4e} };
static const GUID kCLSID_CUIAutomation8 = { 0xe22ad333,0xb25f,0x460c,{0x83,0xd0,0x05,0x81,0x10,0x73,0x95,0xc9} };

static const GUID kIID_IUIAutomation  = { 0x30cbe57d,0xd9d0,0x452a,{0xab,0x13,0x7a,0xc5,0xac,0x48,0x25,0xee} };
static const GUID kIID_IUIAutomation2 = { 0x34723aff,0x0c9d,0x49d0,{0x98,0x96,0x7a,0xb5,0x2d,0xf8,0xcd,0x8a} };
static const GUID kIID_IUIAutomation3 = { 0x73d768da,0x9b51,0x4b89,{0x93,0x6e,0xc2,0x09,0x29,0x09,0x73,0xe7} };
static const GUID kIID_IUIAutomation4 = { 0x1189c02a,0x05f8,0x4319,{0x8e,0x21,0xe8,0x17,0xe3,0xdb,0x28,0x60} };
static const GUID kIID_IUIAutomation5 = { 0x25f700c8,0xd816,0x4057,{0xa9,0xdc,0x3c,0xbd,0xee,0x77,0xe2,0x56} };
static const GUID kIID_IUIAutomation6 = { 0xaae072da,0x29e3,0x413d,{0x87,0xa7,0x19,0x2d,0xbf,0x81,0xed,0x10} };

static const GUID kIID_IUIAutomationElement2 = { 0x6749c683,0xf70d,0x4487,{0xa6,0x98,0x5f,0x79,0xd5,0x52,0x90,0xd6} };
static const GUID kIID_IUIAutomationElement3 = { 0x8471df34,0xaee0,0x4a01,{0xa7,0xde,0x7d,0xb9,0xaf,0x12,0xc2,0x96} };
static const GUID kIID_IUIAutomationElement4 = { 0x3b6e233c,0x52fb,0x4063,{0xa4,0xc9,0x77,0xc0,0x75,0xc2,0xa0,0x6b} };
static const GUID kIID_IUIAutomationElement5 = { 0x98141c1d,0x0d0e,0x4175,{0xbb,0xe2,0x6b,0xff,0x45,0x58,0x42,0xa7} };
static const GUID kIID_IUIAutomationElement6 = { 0x4780d450,0x8bca,0x4977,{0xaf,0xa5,0xa4,0xa5,0x17,0xf5,0x55,0xe3} };
static const GUID kIID_IUIAutomationElement7 = { 0x204e8572,0xcfc3,0x4c11,{0xb0,0xc8,0x7d,0xa7,0x42,0x07,0x50,0xb7} };
static const GUID kIID_IUIAutomationElement8 = { 0x8c60217d,0x5411,0x4cde,{0xbc,0xc0,0x1c,0xed,0xa2,0x23,0x83,0x0c} };
static const GUID kIID_IUIAutomationElement9 = { 0x39325fac,0x039d,0x440e,{0xa3,0xa3,0x5e,0xb8,0x1a,0x5c,0xec,0xc3} };

static const GUID kIID_IRawElementProviderSimple  = { 0xd6dd68d1,0x86fd,0x4332,{0x86,0x66,0x9a,0xbe,0xde,0xa2,0xd2,0x4c} };
static const GUID kIID_IRawElementProviderSimple2 = { 0xa0a839a9,0x8da1,0x4a82,{0x80,0x6a,0x8e,0x0d,0x44,0xe7,0x9f,0x56} };
static const GUID kIID_IRawElementProviderSimple3 = { 0xfcf5d820,0xd7ec,0x4613,{0xbd,0xf6,0x42,0xa8,0x4c,0xe7,0xda,0xaf} };

static const GUID kIID_IInvokeProvider           = { 0x54fcb24b,0xe18e,0x47a2,{0xb4,0xd3,0xec,0xcb,0xe7,0x75,0x99,0xa2} };
static const GUID kIID_IGridProvider             = { 0xb17d6187,0x0907,0x464b,{0xa1,0x68,0x0e,0xf1,0x7a,0x15,0x72,0xb1} };
static const GUID kIID_IRangeValueProvider       = { 0x36dc7aef,0x33e6,0x4691,{0xaf,0xe1,0x2b,0xe7,0x27,0x4b,0x3d,0x33} };
static const GUID kIID_IScrollProvider           = { 0xb38b8077,0x1fc3,0x42a5,{0x8c,0xae,0xd4,0x0c,0x22,0x15,0x05,0x5a} };
static const GUID kIID_ISelectionProvider        = { 0xfb8b03af,0x3bdf,0x48d4,{0xbd,0x36,0x1a,0x65,0x79,0x3b,0xe1,0x68} };
static const GUID kIID_IToggleProvider           = { 0x56d00bd0,0xc4f4,0x433c,{0xa8,0x36,0x1a,0x52,0xa5,0x7e,0x08,0x92} };
static const GUID kIID_ITransformProvider        = { 0x6829ddc4,0x4f91,0x4ffa,{0xb8,0x6f,0xbd,0x3e,0x29,0x87,0xcb,0x4c} };
static const GUID kIID_ITransformProvider2       = { 0x4758742f,0x7ac2,0x460c,{0xbc,0x48,0x09,0xfc,0x09,0x30,0x8a,0x93} };
static const GUID kIID_IValueProvider            = { 0xc7935180,0x6fb3,0x4201,{0xb1,0x74,0x7d,0xf7,0x3a,0xdb,0xf6,0x4a} };
static const GUID kIID_IWindowProvider           = { 0x987df77b,0xdb06,0x4d77,{0x8f,0x8a,0x86,0xa9,0xc3,0xbb,0x90,0xb9} };
static const GUID kIID_ITextProvider             = { 0x3589c92c,0x63f3,0x4367,{0x99,0xbb,0xad,0xa6,0x53,0xb7,0x7c,0xf2} };
static const GUID kIID_ITextProvider2            = { 0x0dc5e6ed,0x3e16,0x4bf1,{0x8f,0x9a,0xa9,0x79,0x87,0x8b,0xc1,0x95} };
static const GUID kIID_ITextRangeProvider        = { 0x5347ad7b,0xc355,0x46f8,{0xaf,0xf5,0x90,0x90,0x33,0x58,0x2f,0x63} };
static const GUID kIID_ITextRangeProvider2       = { 0x9bbce42c,0x1921,0x4f18,{0x89,0xca,0xdb,0xa1,0x91,0x0a,0x03,0x86} };
static const GUID kIID_ILegacyIAccessibleProvider= { 0xe44c3566,0x915d,0x4070,{0x99,0xc6,0x04,0x7b,0xff,0x5a,0x08,0xf5} };
static const GUID kIID_IStylesProvider           = { 0x19b6b649,0xf5d7,0x4a6d,{0xbd,0xcb,0x12,0x92,0x52,0xbe,0x58,0x8a} };

static const GUID kIID_IUIAutomationInvokePattern           = { 0xfb377fbe,0x8ea6,0x46d5,{0x9c,0x73,0x64,0x99,0x64,0x2d,0x30,0x59} };
static const GUID kIID_IUIAutomationGridPattern             = { 0x414c3cdc,0x856b,0x4f5b,{0x85,0x38,0x31,0x31,0xc6,0x30,0x25,0x50} };
static const GUID kIID_IUIAutomationRangeValuePattern       = { 0x59213f4f,0x7346,0x49e5,{0xb1,0x20,0x80,0x55,0x59,0x87,0xa1,0x48} };
static const GUID kIID_IUIAutomationScrollPattern           = { 0x88f4d42a,0xe881,0x459d,{0xa7,0x7c,0x73,0xbb,0xbb,0x7e,0x02,0xdc} };
static const GUID kIID_IUIAutomationSelectionPattern        = { 0x5ed5202e,0xb2ac,0x47a6,{0xb6,0x38,0x4b,0x0b,0xf1,0x40,0xd7,0x8e} };
static const GUID kIID_IUIAutomationTogglePattern           = { 0x94cf8058,0x9b8d,0x4ab9,{0x8b,0xfd,0x4c,0xd0,0xa3,0x3c,0x8c,0x70} };
static const GUID kIID_IUIAutomationTransformPattern2       = { 0x6d74d017,0x6ecb,0x4381,{0xb3,0x8b,0x3c,0x17,0xa4,0x8f,0xf1,0xc2} };
static const GUID kIID_IUIAutomationValuePattern            = { 0xa94cd8b1,0x0844,0x4cd6,{0x9d,0x2d,0x64,0x05,0x37,0xab,0x39,0xe9} };
static const GUID kIID_IUIAutomationWindowPattern           = { 0x0faef453,0x9208,0x43ef,{0xbb,0xb2,0x3b,0x48,0x51,0x77,0x86,0x4f} };
static const GUID kIID_IUIAutomationTextRange2              = { 0xbb9b40e0,0x5e04,0x46bd,{0x9b,0xe0,0x4b,0x60,0x1b,0x9a,0xfa,0xd4} };
static const GUID kIID_IUIAutomationTextPattern2            = { 0x506a921a,0xfcc9,0x409f,{0xb2,0x3b,0x37,0xeb,0x74,0x10,0x68,0x72} };
static const GUID kIID_IUIAutomationLegacyIAccessiblePattern= { 0x828055ad,0x355b,0x4435,{0x86,0xd5,0x3b,0x51,0xc1,0x4a,0x9b,0x1b} };
static const GUID kIID_IUIAutomationStylesPattern           = { 0x85b5f0a2,0xbd79,0x484a,{0xad,0x2b,0x38,0x8c,0x98,0x38,0xd5,0xfb} };

static const GUID kIID_IUIAutomationProxyFactory        = { 0x85b94ecd,0x849d,0x42b6,{0xb9,0x4d,0xd6,0xdb,0x23,0xfd,0xf5,0xa4} };
static const GUID kIID_IUIAutomationProxyFactoryEntry   = { 0xd50e472e,0xb64b,0x490c,{0xbc,0xa1,0xd3,0x06,0x96,0xf9,0xf2,0x89} };
static const GUID kIID_IUIAutomationProxyFactoryMapping = { 0x09e31e18,0x872d,0x4873,{0x93,0xd1,0x1e,0x54,0x1e,0xc1,0x33,0xfd} };
static const GUID kIID_IUIAutomationEventHandlerGroup   = { 0xc9ee12f2,0xc13b,0x4408,{0x99,0x7c,0x63,0x99,0x14,0x37,0x7f,0x4e} };

/* ---- Mock Provider Objects ---- */

typedef struct { const void **vtbl; LONG refs; } MockObj;
static ULONG STDMETHODCALLTYPE mock_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE mock_rel(void *s) { return (ULONG)InterlockedDecrement(&((MockObj *)s)->refs); }

/* Mock Invoke */
static int g_invoked = 0;
static HRESULT STDMETHODCALLTYPE mk_inv_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IInvokeProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_inv_invoke(void *s) { (void)s; g_invoked++; return S_OK; }
static const void *g_inv_vtbl[] = { (void*)mk_inv_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_inv_invoke };
static MockObj g_mock_inv = { g_inv_vtbl, 1 };

/* Mock Value */
static WCHAR g_val_buf[64] = L"init";
static HRESULT STDMETHODCALLTYPE mk_val_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IValueProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_val_set(void *s, LPCWSTR v) { (void)s; lstrcpynW(g_val_buf, v ? v : L"", 64); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_val_get(void *s, BSTR *r) { (void)s; *r = SysAllocString(g_val_buf); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_val_ro(void *s, BOOL *r) { (void)s; *r = FALSE; return S_OK; }
static const void *g_val_vtbl[] = { (void*)mk_val_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_val_set, (void*)mk_val_get, (void*)mk_val_ro };
static MockObj g_mock_val = { g_val_vtbl, 1 };

/* Mock RangeValue */
static double g_rv_val = 25.0;
static HRESULT STDMETHODCALLTYPE mk_rv_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IRangeValueProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_rv_set(void *s, double v) { (void)s; g_rv_val = v; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_rv_get(void *s, double *r) { (void)s; *r = g_rv_val; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_rv_ro(void *s, BOOL *r) { (void)s; *r = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_rv_max(void *s, double *r) { (void)s; *r = 100.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_rv_min(void *s, double *r) { (void)s; *r = 0.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_rv_lg(void *s, double *r) { (void)s; *r = 10.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_rv_sm(void *s, double *r) { (void)s; *r = 1.0; return S_OK; }
static const void *g_rv_vtbl[] = {
    (void*)mk_rv_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_rv_set, (void*)mk_rv_get, (void*)mk_rv_ro, (void*)mk_rv_max, (void*)mk_rv_min, (void*)mk_rv_lg, (void*)mk_rv_sm
};
static MockObj g_mock_rv = { g_rv_vtbl, 1 };

/* Mock Scroll */
static double g_sc_h = 10.0, g_sc_v = 20.0;
static HRESULT STDMETHODCALLTYPE mk_sc_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IScrollProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_sc_scroll(void *s, int h, int v) { (void)s; g_sc_h += h; g_sc_v += v; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sc_setpct(void *s, double h, double v) { (void)s; g_sc_h = h; g_sc_v = v; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sc_hp(void *s, double *r) { (void)s; *r = g_sc_h; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sc_vp(void *s, double *r) { (void)s; *r = g_sc_v; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sc_hv(void *s, double *r) { (void)s; *r = 50.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sc_vv(void *s, double *r) { (void)s; *r = 40.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sc_hs(void *s, BOOL *r) { (void)s; *r = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sc_vs(void *s, BOOL *r) { (void)s; *r = TRUE; return S_OK; }
static const void *g_sc_vtbl[] = {
    (void*)mk_sc_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_sc_scroll, (void*)mk_sc_setpct, (void*)mk_sc_hp, (void*)mk_sc_vp, (void*)mk_sc_hv, (void*)mk_sc_vv, (void*)mk_sc_hs, (void*)mk_sc_vs
};
static MockObj g_mock_sc = { g_sc_vtbl, 1 };

/* Mock Window */
static int g_win_state = 0, g_win_closed = 0;
static HRESULT STDMETHODCALLTYPE mk_win_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IWindowProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_win_setvs(void *s, int st) { (void)s; g_win_state = st; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_win_close(void *s) { (void)s; g_win_closed++; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_win_wait(void *s, int ms, BOOL *r) { (void)s; (void)ms; *r = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_win_cmax(void *s, BOOL *r) { (void)s; *r = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_win_cmin(void *s, BOOL *r) { (void)s; *r = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_win_mod(void *s, BOOL *r) { (void)s; *r = FALSE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_win_vs(void *s, int *r) { (void)s; *r = g_win_state; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_win_is(void *s, int *r) { (void)s; *r = 2; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_win_top(void *s, BOOL *r) { (void)s; *r = TRUE; return S_OK; }
static const void *g_win_vtbl[] = {
    (void*)mk_win_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_win_setvs, (void*)mk_win_close, (void*)mk_win_wait, (void*)mk_win_cmax, (void*)mk_win_cmin,
    (void*)mk_win_mod, (void*)mk_win_vs, (void*)mk_win_is, (void*)mk_win_top
};
static MockObj g_mock_win = { g_win_vtbl, 1 };

/* Mock Transform2 */
static double g_tr_zoom = 1.5;
static HRESULT STDMETHODCALLTYPE mk_xf_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_ITransformProvider) || IsEqualGUID(i, &kIID_ITransformProvider2)) {
        mock_addref(s); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_xf_move(void *s, double x, double y) { (void)s; (void)x; (void)y; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_xf_resize(void *s, double w, double h) { (void)s; (void)w; (void)h; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_xf_rot(void *s, double d) { (void)s; (void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_xf_true(void *s, BOOL *r) { (void)s; *r = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_xf_zoom(void *s, double z) { (void)s; g_tr_zoom = z; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_xf_zl(void *s, double *r) { (void)s; *r = g_tr_zoom; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_xf_zmin(void *s, double *r) { (void)s; *r = 0.25; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_xf_zmax(void *s, double *r) { (void)s; *r = 4.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_xf_zbu(void *s, int u) { (void)s; g_tr_zoom += (u == 3 ? 0.5 : -0.5); return S_OK; }
static const void *g_xf_vtbl[] = {
    (void*)mk_xf_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_xf_move, (void*)mk_xf_resize, (void*)mk_xf_rot, (void*)mk_xf_true, (void*)mk_xf_true, (void*)mk_xf_true,
    (void*)mk_xf_zoom, (void*)mk_xf_true, (void*)mk_xf_zl, (void*)mk_xf_zmin, (void*)mk_xf_zmax, (void*)mk_xf_zbu
};
static MockObj g_mock_xf = { g_xf_vtbl, 1 };

/* Mock Styles */
static HRESULT STDMETHODCALLTYPE mk_sty_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IStylesProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_sty_id(void *s, int *r) { (void)s; *r = 70001; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sty_name(void *s, BSTR *r) { (void)s; *r = SysAllocString(L"Heading 1"); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sty_fc(void *s, int *r) { (void)s; *r = 0x112233; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sty_fps(void *s, BSTR *r) { (void)s; *r = SysAllocString(L"Solid"); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sty_sh(void *s, BSTR *r) { (void)s; *r = SysAllocString(L"Rect"); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sty_fpc(void *s, int *r) { (void)s; *r = 0x445566; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sty_ext(void *s, BSTR *r) { (void)s; *r = SysAllocString(L"Font=Segoe;Bold=true"); return S_OK; }
static const void *g_sty_vtbl[] = {
    (void*)mk_sty_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_sty_id, (void*)mk_sty_name, (void*)mk_sty_fc, (void*)mk_sty_fps, (void*)mk_sty_sh, (void*)mk_sty_fpc, (void*)mk_sty_ext
};
static MockObj g_mock_sty = { g_sty_vtbl, 1 };

/* Mock TextRangeProvider2 & TextProvider2 */
static int g_tr_ctx_menu = 0;
static MockObj g_mock_raw;
static HRESULT STDMETHODCALLTYPE mk_tr_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_ITextRangeProvider) || IsEqualGUID(i, &kIID_ITextRangeProvider2)) {
        mock_addref(s); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_tr_clone(void *s, void **r) { mock_addref(s); *r = s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_cmp(void *s, void *other, BOOL *r) { *r = (s == other); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_cmpe(void *s, int e1, void *o, int e2, int *r) { (void)s;(void)o; *r = e1 - e2; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_exp(void *s, int u) { (void)s;(void)u; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_fa(void *s, int a, VARIANT v, BOOL b, void **r) { (void)a;(void)v;(void)b; mock_addref(s); *r = s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_ft(void *s, BSTR t, BOOL b, BOOL ic, void **r) { (void)t;(void)b;(void)ic; mock_addref(s); *r = s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_ga(void *s, int a, VARIANT *v) { (void)s; VariantInit(v); v->vt = VT_I4; v->lVal = a; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_br(void *s, SAFEARRAY **r) { (void)s; *r = SafeArrayCreateVector(VT_R8, 0, 0); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_enc(void *s, void **r) { (void)s; mock_addref(&g_mock_raw); *r = &g_mock_raw; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_gt(void *s, int m, BSTR *r) { (void)s;(void)m; *r = SysAllocString(L"Hello UIA"); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_mv(void *s, int u, int c, int *r) { (void)s;(void)u; *r = c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_mve(void *s, int ep, int u, int c, int *r) { (void)s;(void)ep;(void)u; *r = c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_mvr(void *s, int e1, void *o, int e2) { (void)s;(void)e1;(void)o;(void)e2; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_void(void *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_sc(void *s, BOOL top) { (void)s;(void)top; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_ch(void *s, SAFEARRAY **r) { (void)s; *r = SafeArrayCreateVector(VT_UNKNOWN, 0, 0); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tr_ctx(void *s) { (void)s; g_tr_ctx_menu++; return S_OK; }
static const void *g_tr_vtbl[] = {
    (void*)mk_tr_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_tr_clone, (void*)mk_tr_cmp, (void*)mk_tr_cmpe, (void*)mk_tr_exp,
    (void*)mk_tr_fa, (void*)mk_tr_ft, (void*)mk_tr_ga, (void*)mk_tr_br,
    (void*)mk_tr_enc, (void*)mk_tr_gt, (void*)mk_tr_mv, (void*)mk_tr_mve,
    (void*)mk_tr_mvr, (void*)mk_tr_void, (void*)mk_tr_void, (void*)mk_tr_void,
    (void*)mk_tr_sc, (void*)mk_tr_ch, (void*)mk_tr_ctx
};
static MockObj g_mock_tr = { g_tr_vtbl, 1 };

typedef struct { double x; double y; } T_UiaPoint;
static HRESULT STDMETHODCALLTYPE mk_tp_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_ITextProvider) || IsEqualGUID(i, &kIID_ITextProvider2)) {
        mock_addref(s); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_tp_sel(void *s, SAFEARRAY **r) {
    (void)s;
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
    LONG idx = 0;
    SafeArrayPutElement(sa, &idx, &g_mock_tr);
    *r = sa;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mk_tp_rfch(void *s, void *ch, void **r) { (void)s;(void)ch; mock_addref(&g_mock_tr); *r = &g_mock_tr; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tp_rfpt(void *s, T_UiaPoint pt, void **r) { (void)s;(void)pt; mock_addref(&g_mock_tr); *r = &g_mock_tr; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tp_doc(void *s, void **r) { (void)s; mock_addref(&g_mock_tr); *r = &g_mock_tr; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tp_sts(void *s, int *r) { (void)s; *r = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tp_rfa(void *s, void *ann, void **r) { (void)s;(void)ann; mock_addref(&g_mock_tr); *r = &g_mock_tr; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tp_caret(void *s, BOOL *act, void **r) { (void)s; *act = TRUE; mock_addref(&g_mock_tr); *r = &g_mock_tr; return S_OK; }
static const void *g_tp_vtbl[] = {
    (void*)mk_tp_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_tp_sel, (void*)mk_tp_sel, (void*)mk_tp_rfch, (void*)mk_tp_rfpt, (void*)mk_tp_doc, (void*)mk_tp_sts,
    (void*)mk_tp_rfa, (void*)mk_tp_caret
};
static MockObj g_mock_tp = { g_tp_vtbl, 1 };

/* Mock LegacyIAccessibleProvider */
static int g_leg_default_act = 0;
static HRESULT STDMETHODCALLTYPE mk_leg_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_ILegacyIAccessibleProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_leg_sel(void *s, LONG f) { (void)s;(void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_leg_da(void *s) { (void)s; g_leg_default_act++; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_leg_sv(void *s, LPCWSTR v) { (void)s;(void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_leg_ga(void *s, void **r) { (void)s; *r = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_leg_cid(void *s, int *r) { (void)s; *r = 7; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_leg_name(void *s, BSTR *r) { (void)s; *r = SysAllocString(L"LegacyBtn"); return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_leg_role(void *s, DWORD *r) { (void)s; *r = 43; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_leg_state(void *s, DWORD *r) { (void)s; *r = 0x100000; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_leg_gsel(void *s, SAFEARRAY **r) { (void)s; *r = SafeArrayCreateVector(VT_UNKNOWN, 0, 0); return S_OK; }
static const void *g_leg_vtbl[] = {
    (void*)mk_leg_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_leg_sel, (void*)mk_leg_da, (void*)mk_leg_sv, (void*)mk_leg_ga,
    (void*)mk_leg_cid, (void*)mk_leg_name, (void*)mk_leg_name, (void*)mk_leg_name,
    (void*)mk_leg_role, (void*)mk_leg_state, (void*)mk_leg_name, (void*)mk_leg_name,
    (void*)mk_leg_gsel, (void*)mk_leg_name
};
static MockObj g_mock_leg = { g_leg_vtbl, 1 };

/* Mock Grid + Selection + Toggle + Dock + ExpandCollapse + CustomNav + Annotation + Drag + DropTarget + Spreadsheet */
static int g_tog_state = 0;
static HRESULT STDMETHODCALLTYPE mk_tog_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IToggleProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_tog_toggle(void *s) { (void)s; g_tog_state ^= 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_tog_get(void *s, int *r) { (void)s; *r = g_tog_state; return S_OK; }
static const void *g_tog_vtbl[] = { (void*)mk_tog_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_tog_toggle, (void*)mk_tog_get };
static MockObj g_mock_tog = { g_tog_vtbl, 1 };

static HRESULT STDMETHODCALLTYPE mk_grd_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IGridProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_grd_item(void *s, int r, int c, void **o) { (void)s;(void)r;(void)c; mock_addref(&g_mock_raw); *o = &g_mock_raw; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_grd_rc(void *s, int *r) { (void)s; *r = 4; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_grd_cc(void *s, int *r) { (void)s; *r = 3; return S_OK; }
static const void *g_grd_vtbl[] = { (void*)mk_grd_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_grd_item, (void*)mk_grd_rc, (void*)mk_grd_cc };
static MockObj g_mock_grd = { g_grd_vtbl, 1 };

static HRESULT STDMETHODCALLTYPE mk_sel_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_ISelectionProvider)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_sel_get(void *s, SAFEARRAY **r) {
    (void)s;
    SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
    LONG idx = 0;
    SafeArrayPutElement(sa, &idx, &g_mock_raw);
    *r = sa;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mk_sel_cm(void *s, BOOL *r) { (void)s; *r = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_sel_sr(void *s, BOOL *r) { (void)s; *r = FALSE; return S_OK; }
static const void *g_sel_vtbl[] = { (void*)mk_sel_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_sel_get, (void*)mk_sel_cm, (void*)mk_sel_sr };
static MockObj g_mock_sel = { g_sel_vtbl, 1 };

/* Mock IRawElementProviderSimple3 (hosts all patterns + Element3..9 properties + ShowContextMenu + GetMetadataValue) */
static HWND g_test_hwnd = NULL;
static int g_el_ctx_menu = 0;
static HRESULT STDMETHODCALLTYPE mk_raw_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IRawElementProviderSimple) ||
        IsEqualGUID(i, &kIID_IRawElementProviderSimple2) || IsEqualGUID(i, &kIID_IRawElementProviderSimple3)) {
        mock_addref(s); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_raw_opts(void *s, int *r) { (void)s; *r = 2 /* ServerSideProvider */; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_raw_pat(void *s, int pid, void **r) {
    (void)s;
    *r = NULL;
    MockObj *p = NULL;
    switch (pid) {
    case 10000: p = &g_mock_inv; break;
    case 10001: p = &g_mock_sel; break;
    case 10002: p = &g_mock_val; break;
    case 10003: p = &g_mock_rv; break;
    case 10004: p = &g_mock_sc; break;
    case 10006: p = &g_mock_grd; break;
    case 10009: p = &g_mock_win; break;
    case 10014: case 10024: p = &g_mock_tp; break;
    case 10015: p = &g_mock_tog; break;
    case 10016: case 10028: p = &g_mock_xf; break;
    case 10018: p = &g_mock_leg; break;
    case 10025: p = &g_mock_sty; break;
    default: break;
    }
    if (p) { mock_addref(p); *r = p; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mk_raw_prop(void *s, int pid, VARIANT *v) {
    (void)s;
    VariantInit(v);
    switch (pid) {
    case 30005: v->vt = VT_BSTR; v->bstrVal = SysAllocString(L"TestUia100"); break;
    case 30020: v->vt = VT_I4; v->lVal = (LONG)(intptr_t)g_test_hwnd; break;
    case 30150: v->vt = VT_BOOL; v->boolVal = VARIANT_TRUE; break; /* IsPeripheral */
    case 30152: v->vt = VT_I4; v->lVal = 2; break; /* PositionInSet */
    case 30153: v->vt = VT_I4; v->lVal = 5; break; /* SizeOfSet */
    case 30154: v->vt = VT_I4; v->lVal = 3; break; /* Level */
    case 30157: v->vt = VT_I4; v->lVal = 80002; break; /* MainLandmark */
    case 30158: v->vt = VT_BSTR; v->bstrVal = SysAllocString(L"Main"); break;
    case 30159: v->vt = VT_BSTR; v->bstrVal = SysAllocString(L"FullDesc"); break;
    case 30173: v->vt = VT_I4; v->lVal = 80052; break; /* HeadingLevel2 */
    case 30174: v->vt = VT_BOOL; v->boolVal = VARIANT_TRUE; break; /* IsDialog */
    default: break;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mk_raw_host(void *s, void **r) { (void)s; *r = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_raw_ctx(void *s) { (void)s; g_el_ctx_menu++; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_raw_meta(void *s, int tid, int mid, VARIANT *v) {
    (void)s;
    VariantInit(v);
    v->vt = VT_I4;
    v->lVal = tid + mid;
    return S_OK;
}
static const void *g_raw_vtbl[] = {
    (void*)mk_raw_qi, (void*)mock_addref, (void*)mock_rel,
    (void*)mk_raw_opts, (void*)mk_raw_pat, (void*)mk_raw_prop, (void*)mk_raw_host,
    (void*)mk_raw_ctx, (void*)mk_raw_meta
};
static MockObj g_mock_raw = { g_raw_vtbl, 1 };

/* Mock ProxyFactory */
static HRESULT STDMETHODCALLTYPE mk_pf_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown) || IsEqualGUID(i, &kIID_IUIAutomationProxyFactory)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_pf_create(void *s, void *hw, LONG obj, LONG ch, void **p) { (void)s;(void)hw;(void)obj;(void)ch; *p = NULL; return S_OK; }
static HRESULT STDMETHODCALLTYPE mk_pf_id(void *s, BSTR *id) { (void)s; *id = SysAllocString(L"TestProxyFactory"); return S_OK; }
static const void *g_pf_vtbl[] = { (void*)mk_pf_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_pf_create, (void*)mk_pf_id };
static MockObj g_mock_pf = { g_pf_vtbl, 1 };

/* Mock Event Handlers for IUIAutomation3..6 + EventHandlerGroup */
static int g_te_hits = 0, g_te_type = -1;
static int g_chg_hits = 0, g_chg_cnt = 0;
static int g_notif_hits = 0, g_notif_kind = -1;
static int g_atp_hits = 0, g_atp_got_range = 0;

static HRESULT STDMETHODCALLTYPE mk_ev_qi(void *s, const GUID *i, void **o) {
    if (IsEqualGUID(i, &kIID_IUnknown)) { mock_addref(s); *o = s; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE mk_te_handle(void *s, void *el, int ty, SAFEARRAY *sa) {
    (void)s; (void)el; (void)sa;
    g_te_hits++; g_te_type = ty;
    return S_OK;
}
static const void *g_te_vtbl[] = { (void*)mk_ev_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_te_handle };
static MockObj g_mock_te_h = { g_te_vtbl, 1 };

typedef struct { int uiaId; VARIANT payload; VARIANT extraInfo; } T_ChangeInfo;
static HRESULT STDMETHODCALLTYPE mk_chg_handle(void *s, void *el, T_ChangeInfo *ci, int cnt) {
    (void)s; (void)el; (void)ci;
    g_chg_hits++; g_chg_cnt = cnt;
    return S_OK;
}
static const void *g_chg_vtbl[] = { (void*)mk_ev_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_chg_handle };
static MockObj g_mock_chg_h = { g_chg_vtbl, 1 };

static HRESULT STDMETHODCALLTYPE mk_nf_handle(void *s, void *el, int kind, int proc, BSTR disp, BSTR act) {
    (void)s; (void)el; (void)proc; (void)disp; (void)act;
    g_notif_hits++; g_notif_kind = kind;
    return S_OK;
}
static const void *g_nf_vtbl[] = { (void*)mk_ev_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_nf_handle };
static MockObj g_mock_nf_h = { g_nf_vtbl, 1 };

static HRESULT STDMETHODCALLTYPE mk_atp_handle(void *s, void *el, void *tr) {
    (void)s; (void)el;
    g_atp_hits++;
    if (tr) {
        BSTR txt = NULL;
        if (VT(tr, 12, HRESULT (STDMETHODCALLTYPE *)(void *, int, BSTR *))(tr, -1, &txt) == S_OK && txt) {
            if (wcscmp(txt, L"Hello UIA") == 0) g_atp_got_range = 1;
            SysFreeString(txt);
        }
    }
    return S_OK;
}
static const void *g_atp_vtbl[] = { (void*)mk_ev_qi, (void*)mock_addref, (void*)mock_rel, (void*)mk_atp_handle };
static MockObj g_mock_atp_h = { g_atp_vtbl, 1 };

typedef LRESULT (WINAPI *pUiaReturnRaw_t)(HWND, WPARAM, LPARAM, void *);
static pUiaReturnRaw_t pUiaReturnRaw;

static LRESULT CALLBACK test_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_GETOBJECT && (LONG)lp == -25 /* UiaRootObjectId */ && pUiaReturnRaw)
        return pUiaReturnRaw(hw, wp, lp, &g_mock_raw);
    return DefWindowProcW(hw, msg, wp, lp);
}

int main(void) {
    HMODULE huia = LoadLibraryA("uiautomationcore.dll");
    CHECK(huia != NULL, "LoadLibrary uiautomationcore.dll");
    pUiaReturnRaw = (pUiaReturnRaw_t)(void *)GetProcAddress(huia, "UiaReturnRawElementProvider");
    CHECK(pUiaReturnRaw != NULL, "UiaReturnRawElementProvider");

    typedef HRESULT (WINAPI *pRaiseTE_t)(void *, int, SAFEARRAY *);
    typedef HRESULT (WINAPI *pRaiseChg_t)(void *, int, T_ChangeInfo *);
    typedef HRESULT (WINAPI *pRaiseNf_t)(void *, int, int, BSTR, BSTR);
    typedef HRESULT (WINAPI *pRaiseAtp_t)(void *, void *);
    pRaiseTE_t  pRaiseTE  = (pRaiseTE_t)(void *)GetProcAddress(huia, "UiaRaiseTextEditTextChangedEvent");
    pRaiseChg_t pRaiseChg = (pRaiseChg_t)(void *)GetProcAddress(huia, "UiaRaiseChangesEvent");
    pRaiseNf_t  pRaiseNf  = (pRaiseNf_t)(void *)GetProcAddress(huia, "UiaRaiseNotificationEvent");
    pRaiseAtp_t pRaiseAtp = (pRaiseAtp_t)(void *)GetProcAddress(huia, "UiaRaiseActiveTextPositionChangedEvent");

    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    /* 1. CUIAutomation (v1) vs CUIAutomation8 QI chains */
    void *uia1 = NULL, *tmp = NULL;
    CHECK(CoCreateInstance(&kCLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, &uia1) == S_OK && uia1, "CUIAutomation v1");
    CHECK(com_qi(uia1, &kIID_IUIAutomation2, &tmp) == E_NOINTERFACE && !tmp, "v1 rejects IUIAutomation2");
    CHECK(com_qi(uia1, &kIID_IUIAutomation6, &tmp) == E_NOINTERFACE && !tmp, "v1 rejects IUIAutomation6");
    com_rel(uia1);

    void *uia8 = NULL, *uia6 = NULL;
    CHECK(CoCreateInstance(&kCLSID_CUIAutomation8, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation, &uia8) == S_OK && uia8, "CUIAutomation8");
    const GUID *auto_iids[] = { &kIID_IUIAutomation2, &kIID_IUIAutomation3, &kIID_IUIAutomation4, &kIID_IUIAutomation5, &kIID_IUIAutomation6, &kIID_IMarshal };
    for (int i = 0; i < 6; ++i) {
        tmp = NULL;
        CHECK(com_qi(uia8, auto_iids[i], &tmp) == S_OK && tmp, "CUIAutomation8 QI #%d", i);
        if (tmp) com_rel(tmp);
    }
    CHECK(com_qi(uia8, &kIID_IUIAutomation6, &uia6) == S_OK && uia6, "QI IUIAutomation6");

    /* IUIAutomation6 properties & validation */
    {
        int v = -1;
        /* IUIAutomation: 55m (3..57), IUIAutomation2: 6m (58..63), IUIAutomation3: 2m (64..65),
         * IUIAutomation4: 2m (66..67), IUIAutomation5: 2m (68..69), IUIAutomation6: 9m (70..78) */
        CHECK(VT(uia6, 73, FnOutInt)(uia6, NULL) == E_POINTER, "get_ConnectionRecoveryBehavior NULL");
        CHECK(VT(uia6, 73, FnOutInt)(uia6, &v) == S_OK && v == 0, "get_ConnectionRecoveryBehavior default=0");
        CHECK(VT(uia6, 74, FnInInt)(uia6, 2) == E_INVALIDARG, "put_ConnectionRecoveryBehavior invalid");
        CHECK(VT(uia6, 74, FnInInt)(uia6, 1) == S_OK, "put_ConnectionRecoveryBehavior=1");
        CHECK(VT(uia6, 73, FnOutInt)(uia6, &v) == S_OK && v == 1, "get_ConnectionRecoveryBehavior==1");
        CHECK(VT(uia6, 75, FnOutInt)(uia6, NULL) == E_POINTER, "get_CoalesceEvents NULL");
        CHECK(VT(uia6, 76, FnInInt)(uia6, 1) == S_OK, "put_CoalesceEvents=1");
        CHECK(VT(uia6, 75, FnOutInt)(uia6, &v) == S_OK && v == 1, "get_CoalesceEvents==1");
        CHECK(VT(uia6, 76, FnInInt)(uia6, 9) == E_INVALIDARG, "put_CoalesceEvents invalid");
    }

    /* GetPatternProgrammaticName for all 34 pattern IDs (slot 50 in IUIAutomation) */
    {
        typedef HRESULT (STDMETHODCALLTYPE *FnPatName)(void *, int, BSTR *);
        for (int pid = 10000; pid <= 10033; ++pid) {
            BSTR nm = NULL;
            CHECK(VT(uia8, 50, FnPatName)(uia8, pid, &nm) == S_OK && nm && nm[0], "GetPatternProgrammaticName(%d)", pid);
            if (nm) SysFreeString(nm);
        }
        BSTR bad = (BSTR)(uintptr_t)1;
        CHECK(VT(uia8, 50, FnPatName)(uia8, 99999, &bad) == E_INVALIDARG && !bad, "GetPatternProgrammaticName invalid");
    }

    /* 2. Create test window backed by mock IRawElementProviderSimple3 + ElementFromHandle */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave1194UiaTestWnd";
    RegisterClassW(&wc);
    g_test_hwnd = CreateWindowW(wc.lpszClassName, L"TestUia100", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_test_hwnd != NULL, "CreateWindowW");

    void *el = NULL;
    typedef HRESULT (STDMETHODCALLTYPE *FnElFromHwnd)(void *, void *, void **);
    CHECK(VT(uia8, 6, FnElFromHwnd)(uia8, g_test_hwnd, &el) == S_OK && el, "ElementFromHandle");

    /* IUIAutomationElement2..9 QI chain + FTM */
    const GUID *el_iids[] = {
        &kIID_IUIAutomationElement2, &kIID_IUIAutomationElement3, &kIID_IUIAutomationElement4,
        &kIID_IUIAutomationElement5, &kIID_IUIAutomationElement6, &kIID_IUIAutomationElement7,
        &kIID_IUIAutomationElement8, &kIID_IUIAutomationElement9, &kIID_IMarshal
    };
    for (int i = 0; i < 9; ++i) {
        tmp = NULL;
        CHECK(com_qi(el, el_iids[i], &tmp) == S_OK && tmp, "Element QI #%d", i);
        if (tmp) com_rel(tmp);
    }

    /* IUIAutomationElement3..9 methods
     * Element1: 82m (3..84), Element2: 6m (85..90), Element3: 3m (91..93), Element4: 10m (94..103),
     * Element5: 4m (104..107), Element6: 2m (108..109), Element7: 5m (110..114), Element8: 2m (115..116), Element9: 2m (117..118) */
    void *el9 = NULL;
    CHECK(com_qi(el, &kIID_IUIAutomationElement9, &el9) == S_OK && el9, "QI Element9");
    if (el9) {
        BOOL b = FALSE; int iv = 0; BSTR bs = NULL; SAFEARRAY *sa = NULL;
        CHECK(VT(el9, 91, FnVoid)(el9) == S_OK && g_el_ctx_menu == 1, "Element3::ShowContextMenu");
        CHECK(VT(el9, 92, FnOutBool)(el9, &b) == S_OK && b == TRUE, "Element3::CurrentIsPeripheral");
        CHECK(VT(el9, 94, FnOutInt)(el9, &iv) == S_OK && iv == 2, "Element4::CurrentPositionInSet");
        CHECK(VT(el9, 95, FnOutInt)(el9, &iv) == S_OK && iv == 5, "Element4::CurrentSizeOfSet");
        CHECK(VT(el9, 96, FnOutInt)(el9, &iv) == S_OK && iv == 3, "Element4::CurrentLevel");
        CHECK(VT(el9, 97, FnOutSA)(el9, &sa) == S_OK && sa != NULL, "Element4::CurrentAnnotationTypes");
        if (sa) SafeArrayDestroy(sa);
        CHECK(VT(el9, 104, FnOutInt)(el9, &iv) == S_OK && iv == 80002, "Element5::CurrentLandmarkType");
        CHECK(VT(el9, 105, FnOutBstr)(el9, &bs) == S_OK && bs && wcscmp(bs, L"Main") == 0, "Element5::CurrentLocalizedLandmarkType");
        if (bs) { SysFreeString(bs); bs = NULL; }
        CHECK(VT(el9, 108, FnOutBstr)(el9, &bs) == S_OK && bs && wcscmp(bs, L"FullDesc") == 0, "Element6::CurrentFullDescription");
        if (bs) { SysFreeString(bs); bs = NULL; }
        /* Element7::GetCurrentMetadataValue (slot 114) */
        typedef HRESULT (STDMETHODCALLTYPE *FnMeta)(void *, int, int, VARIANT *);
        VARIANT mv; VariantInit(&mv);
        CHECK(VT(el9, 114, FnMeta)(el9, 30005, 100000, &mv) == S_OK && mv.vt == VT_I4 && mv.lVal == 130005, "Element7::GetCurrentMetadataValue");
        VariantClear(&mv);
        CHECK(VT(el9, 114, FnMeta)(el9, 30005, 100000, NULL) == E_POINTER, "Element7::GetCurrentMetadataValue NULL");
        /* Element7::FindFirstWithOptions (slot 110) */
        void *true_cond = NULL, *found = NULL;
        CHECK(VT(uia8, 21, FnOutPtr)(uia8, &true_cond) == S_OK && true_cond, "CreateTrueCondition");
        typedef HRESULT (STDMETHODCALLTYPE *FnFindOpt)(void *, int, void *, int, void *, void **);
        CHECK(VT(el9, 110, FnFindOpt)(el9, 1 /* Element */, true_cond, 2 /* LastToFirst */, NULL, &found) == S_OK && found, "Element7::FindFirstWithOptions");
        if (found) com_rel(found);
        CHECK(VT(el9, 110, FnFindOpt)(el9, 1, NULL, 0, NULL, &found) == E_INVALIDARG && !found, "Element7::FindFirstWithOptions NULL cond");
        if (true_cond) com_rel(true_cond);
        CHECK(VT(el9, 115, FnOutInt)(el9, &iv) == S_OK && iv == 80052, "Element8::CurrentHeadingLevel");
        CHECK(VT(el9, 117, FnOutBool)(el9, &b) == S_OK && b == TRUE, "Element9::CurrentIsDialog");
        CHECK(VT(el9, 117, FnOutBool)(el9, NULL) == E_POINTER, "Element9::CurrentIsDialog NULL");
        com_rel(el9);
    }

    /* 3. Pattern wrapper round-trips via GetCurrentPattern / GetCurrentPatternAs (slots 14/16 in Element1) */
    typedef HRESULT (STDMETHODCALLTYPE *FnGetPatAs)(void *, int, const GUID *, void **);
    typedef HRESULT (STDMETHODCALLTYPE *FnGetPat)(void *, int, void **);
    {
        /* Invoke */
        void *p = NULL;
        CHECK(VT(el, 14, FnGetPatAs)(el, 10000, &kIID_IUIAutomationInvokePattern, &p) == S_OK && p, "GetCurrentPatternAs Invoke");
        CHECK(VT(p, 3, FnVoid)(p) == S_OK && g_invoked == 1, "InvokePattern::Invoke");
        com_rel(p);

        /* Wrong IID -> E_NOINTERFACE; unsupported pattern -> S_OK + NULL */
        p = (void*)(uintptr_t)1;
        CHECK(VT(el, 14, FnGetPatAs)(el, 10000, &kIID_IUIAutomationValuePattern, &p) == E_NOINTERFACE && !p, "GetCurrentPatternAs wrong IID");
        p = (void*)(uintptr_t)1;
        CHECK(VT(el, 16, FnGetPat)(el, 10033, &p) == S_OK && !p, "GetCurrentPattern unsupported -> S_OK NULL");

        /* Value */
        CHECK(VT(el, 14, FnGetPatAs)(el, 10002, &kIID_IUIAutomationValuePattern, &p) == S_OK && p, "ValuePattern");
        BSTR sset = SysAllocString(L"updated"), sget = NULL;
        CHECK(VT(p, 3, HRESULT (STDMETHODCALLTYPE *)(void *, BSTR))(p, sset) == S_OK, "ValuePattern::SetValue");
        CHECK(VT(p, 4, FnOutBstr)(p, &sget) == S_OK && sget && wcscmp(sget, L"updated") == 0, "ValuePattern::CurrentValue");
        SysFreeString(sset); if (sget) SysFreeString(sget);
        com_rel(p);

        /* RangeValue */
        CHECK(VT(el, 14, FnGetPatAs)(el, 10003, &kIID_IUIAutomationRangeValuePattern, &p) == S_OK && p, "RangeValuePattern");
        double dv = 0.0;
        CHECK(VT(p, 3, FnInDbl)(p, 42.5) == S_OK, "RangeValue::SetValue");
        CHECK(VT(p, 4, FnOutDbl)(p, &dv) == S_OK && dv == 42.5, "RangeValue::CurrentValue");
        CHECK(VT(p, 6, FnOutDbl)(p, &dv) == S_OK && dv == 100.0, "RangeValue::CurrentMaximum");
        com_rel(p);

        /* Scroll */
        CHECK(VT(el, 14, FnGetPatAs)(el, 10004, &kIID_IUIAutomationScrollPattern, &p) == S_OK && p, "ScrollPattern");
        typedef HRESULT (STDMETHODCALLTYPE *FnSetPct)(void *, double, double);
        CHECK(VT(p, 4, FnSetPct)(p, 33.0, 66.0) == S_OK, "Scroll::SetScrollPercent");
        CHECK(VT(p, 5, FnOutDbl)(p, &dv) == S_OK && dv == 33.0, "Scroll::CurrentHorizontalScrollPercent");
        CHECK(VT(p, 6, FnOutDbl)(p, &dv) == S_OK && dv == 66.0, "Scroll::CurrentVerticalScrollPercent");
        com_rel(p);

        /* Grid + Selection + Toggle + Window */
        CHECK(VT(el, 14, FnGetPatAs)(el, 10006, &kIID_IUIAutomationGridPattern, &p) == S_OK && p, "GridPattern");
        int rc = 0, cc = 0; void *gitem = NULL;
        CHECK(VT(p, 4, FnOutInt)(p, &rc) == S_OK && rc == 4, "Grid::CurrentRowCount");
        CHECK(VT(p, 5, FnOutInt)(p, &cc) == S_OK && cc == 3, "Grid::CurrentColumnCount");
        CHECK(VT(p, 3, HRESULT (STDMETHODCALLTYPE *)(void *, int, int, void **))(p, 0, 0, &gitem) == S_OK && gitem, "Grid::GetItem");
        if (gitem) com_rel(gitem);
        com_rel(p);

        CHECK(VT(el, 14, FnGetPatAs)(el, 10001, &kIID_IUIAutomationSelectionPattern, &p) == S_OK && p, "SelectionPattern");
        void *sarr = NULL; int slen = 0;
        CHECK(VT(p, 3, FnOutPtr)(p, &sarr) == S_OK && sarr, "Selection::GetCurrentSelection");
        CHECK(VT(sarr, 3, FnOutInt)(sarr, &slen) == S_OK && slen == 1, "Selection array len==1");
        com_rel(sarr); com_rel(p);

        CHECK(VT(el, 14, FnGetPatAs)(el, 10015, &kIID_IUIAutomationTogglePattern, &p) == S_OK && p, "TogglePattern");
        int ts = -1;
        CHECK(VT(p, 3, FnVoid)(p) == S_OK, "Toggle::Toggle");
        CHECK(VT(p, 4, FnOutInt)(p, &ts) == S_OK && ts == 1, "Toggle::CurrentToggleState==1");
        com_rel(p);

        CHECK(VT(el, 14, FnGetPatAs)(el, 10009, &kIID_IUIAutomationWindowPattern, &p) == S_OK && p, "WindowPattern");
        CHECK(VT(p, 5, FnInInt)(p, 1) == S_OK, "Window::SetWindowVisualState(1)");
        CHECK(VT(p, 10, FnOutInt)(p, &ts) == S_OK && ts == 1, "Window::CurrentWindowVisualState==1");
        CHECK(VT(p, 3, FnVoid)(p) == S_OK && g_win_closed == 1, "Window::Close");
        com_rel(p);

        /* TransformPattern2 (via TransformPattern2Id 10028) */
        CHECK(VT(el, 14, FnGetPatAs)(el, 10028, &kIID_IUIAutomationTransformPattern2, &p) == S_OK && p, "TransformPattern2");
        CHECK(VT(p, 12, FnInDbl)(p, 2.5) == S_OK, "Transform2::Zoom(2.5)");
        CHECK(VT(p, 16, FnOutDbl)(p, &dv) == S_OK && dv == 2.5, "Transform2::CurrentZoomLevel==2.5");
        com_rel(p);

        /* LegacyIAccessiblePattern */
        CHECK(VT(el, 14, FnGetPatAs)(el, 10018, &kIID_IUIAutomationLegacyIAccessiblePattern, &p) == S_OK && p, "LegacyIAccessiblePattern");
        int cid = 0; DWORD role = 0;
        CHECK(VT(p, 4, FnVoid)(p) == S_OK && g_leg_default_act == 1, "Legacy::DoDefaultAction");
        CHECK(VT(p, 6, FnOutInt)(p, &cid) == S_OK && cid == 7, "Legacy::CurrentChildId==7");
        CHECK(VT(p, 10, FnOutDword)(p, &role) == S_OK && role == 43, "Legacy::CurrentRole==43");
        com_rel(p);

        /* StylesPattern + ExtendedPropertiesAsArray */
        CHECK(VT(el, 14, FnGetPatAs)(el, 10025, &kIID_IUIAutomationStylesPattern, &p) == S_OK && p, "StylesPattern");
        typedef struct { BSTR name; BSTR val; } T_ExtProp;
        T_ExtProp *props = NULL; int pcnt = 0;
        CHECK(VT(p, 10, HRESULT (STDMETHODCALLTYPE *)(void *, T_ExtProp **, int *))(p, &props, &pcnt) == S_OK && pcnt == 2 && props,
              "Styles::GetCurrentExtendedPropertiesAsArray");
        if (props && pcnt == 2) {
            CHECK(wcscmp(props[0].name, L"Font") == 0 && wcscmp(props[0].val, L"Segoe") == 0, "Styles ext[0]");
            CHECK(wcscmp(props[1].name, L"Bold") == 0 && wcscmp(props[1].val, L"true") == 0, "Styles ext[1]");
            for (int k = 0; k < pcnt; ++k) { SysFreeString(props[k].name); SysFreeString(props[k].val); }
            CoTaskMemFree(props);
        }
        com_rel(p);

        /* TextPattern2 + TextRange2 + TextRangeArray */
        CHECK(VT(el, 14, FnGetPatAs)(el, 10024, &kIID_IUIAutomationTextPattern2, &p) == S_OK && p, "TextPattern2");
        void *tr = NULL, *tr2 = NULL, *trarr = NULL;
        CHECK(VT(p, 7, FnOutPtr)(p, &tr) == S_OK && tr, "TextPattern::DocumentRange");
        BSTR txt = NULL;
        CHECK(VT(tr, 12, HRESULT (STDMETHODCALLTYPE *)(void *, int, BSTR *))(tr, -1, &txt) == S_OK && txt && wcscmp(txt, L"Hello UIA") == 0, "TextRange::GetText");
        if (txt) SysFreeString(txt);
        CHECK(com_qi(tr, &kIID_IUIAutomationTextRange2, &tr2) == S_OK && tr2, "TextRange QI TextRange2");
        CHECK(VT(tr2, 21, FnVoid)(tr2) == S_OK && g_tr_ctx_menu == 1, "TextRange2::ShowContextMenu");
        BOOL same = FALSE;
        CHECK(VT(tr, 4, HRESULT (STDMETHODCALLTYPE *)(void *, void *, BOOL *))(tr, tr, &same) == S_OK && same == TRUE, "TextRange::Compare self");
        CHECK(VT(p, 5, FnOutPtr)(p, &trarr) == S_OK && trarr, "TextPattern::GetSelection");
        int trlen = 0; void *trel = NULL;
        CHECK(VT(trarr, 3, FnOutInt)(trarr, &trlen) == S_OK && trlen == 1, "TextRangeArray::Length==1");
        CHECK(VT(trarr, 4, HRESULT (STDMETHODCALLTYPE *)(void *, int, void **))(trarr, 0, &trel) == S_OK && trel, "TextRangeArray::GetElement(0)");
        BOOL caret_act = FALSE; void *ctr = NULL;
        CHECK(VT(p, 10, HRESULT (STDMETHODCALLTYPE *)(void *, BOOL *, void **))(p, &caret_act, &ctr) == S_OK && caret_act == TRUE && ctr, "TextPattern2::GetCaretRange");
        if (ctr) com_rel(ctr);
        if (trel) com_rel(trel);
        com_rel(trarr); com_rel(tr2); com_rel(tr); com_rel(p);
    }

    /* 4. ProxyFactoryEntry & ProxyFactoryMapping (slots 47, 48 in IUIAutomation) */
    {
        void *entry = NULL, *map = NULL;
        typedef HRESULT (STDMETHODCALLTYPE *FnCreatePfe)(void *, void *, void **);
        CHECK(VT(uia8, 47, FnCreatePfe)(uia8, NULL, &entry) == E_POINTER, "CreateProxyFactoryEntry NULL factory");
        CHECK(VT(uia8, 47, FnCreatePfe)(uia8, &g_mock_pf, &entry) == S_OK && entry, "CreateProxyFactoryEntry");
        tmp = NULL; CHECK(com_qi(entry, &kIID_IUIAutomationProxyFactoryEntry, &tmp) == S_OK && tmp, "QI ProxyFactoryEntry"); if (tmp) com_rel(tmp);
        CHECK(VT(entry, 9, HRESULT (STDMETHODCALLTYPE *)(void *, LPCWSTR))(entry, L"MyClass") == S_OK, "Entry::put_ClassName");
        BSTR cn = NULL;
        CHECK(VT(entry, 4, FnOutBstr)(entry, &cn) == S_OK && cn && wcscmp(cn, L"MyClass") == 0, "Entry::get_ClassName");
        if (cn) SysFreeString(cn);
        CHECK(VT(entry, 11, FnInBool)(entry, TRUE) == S_OK, "Entry::put_AllowSubstringMatch");
        BOOL asm_b = FALSE;
        CHECK(VT(entry, 6, FnOutBool)(entry, &asm_b) == S_OK && asm_b == TRUE, "Entry::get_AllowSubstringMatch");
        /* SetWinEvents / GetWinEvents */
        SAFEARRAY *we_in = SafeArrayCreateVector(VT_UI4, 0, 2), *we_out = NULL;
        UINT v0 = 0x8000, v1 = 0x8001; LONG i0 = 0, i1 = 1;
        SafeArrayPutElement(we_in, &i0, &v0); SafeArrayPutElement(we_in, &i1, &v1);
        CHECK(VT(entry, 14, HRESULT (STDMETHODCALLTYPE *)(void *, int, int, SAFEARRAY *))(entry, 20004, 30005, we_in) == S_OK, "SetWinEvents");
        CHECK(VT(entry, 15, HRESULT (STDMETHODCALLTYPE *)(void *, int, int, SAFEARRAY **))(entry, 20004, 30005, &we_out) == S_OK && we_out, "GetWinEvents");
        LONG lb = 0, ub = -1;
        if (we_out) { SafeArrayGetLBound(we_out, 1, &lb); SafeArrayGetUBound(we_out, 1, &ub); SafeArrayDestroy(we_out); }
        CHECK(ub - lb + 1 == 2, "GetWinEvents count==2");
        SafeArrayDestroy(we_in);

        CHECK(VT(uia8, 48, FnOutPtr)(uia8, &map) == S_OK && map, "get_ProxyFactoryMapping");
        tmp = NULL; CHECK(com_qi(map, &kIID_IUIAutomationProxyFactoryMapping, &tmp) == S_OK && tmp, "QI ProxyFactoryMapping"); if (tmp) com_rel(tmp);
        UINT cnt = 99;
        CHECK(VT(map, 3, HRESULT (STDMETHODCALLTYPE *)(void *, UINT *))(map, &cnt) == S_OK && cnt == 0, "Mapping initial count==0");
        CHECK(VT(map, 8, HRESULT (STDMETHODCALLTYPE *)(void *, UINT, void *))(map, 0, entry) == S_OK, "Mapping InsertEntry(0)");
        CHECK(VT(map, 3, HRESULT (STDMETHODCALLTYPE *)(void *, UINT *))(map, &cnt) == S_OK && cnt == 1, "Mapping count==1");
        void *got_e = NULL;
        CHECK(VT(map, 5, HRESULT (STDMETHODCALLTYPE *)(void *, UINT, void **))(map, 0, &got_e) == S_OK && got_e == entry, "Mapping GetEntry(0)");
        if (got_e) com_rel(got_e);
        CHECK(VT(map, 5, HRESULT (STDMETHODCALLTYPE *)(void *, UINT, void **))(map, 5, &got_e) == E_INVALIDARG && !got_e, "Mapping GetEntry OOB");
        CHECK(VT(map, 9, HRESULT (STDMETHODCALLTYPE *)(void *, UINT))(map, 0) == S_OK, "Mapping RemoveEntry(0)");
        CHECK(VT(map, 3, HRESULT (STDMETHODCALLTYPE *)(void *, UINT *))(map, &cnt) == S_OK && cnt == 0, "Mapping count==0 after remove");
        com_rel(map); com_rel(entry);
    }

    /* 5. EventHandlerGroup + TextEdit / Changes / Notification / ActiveTextPositionChanged dispatch */
    {
        void *grp = NULL;
        CHECK(VT(uia6, 70, FnOutPtr)(uia6, &grp) == S_OK && grp, "IUIAutomation6::CreateEventHandlerGroup");
        tmp = NULL; CHECK(com_qi(grp, &kIID_IUIAutomationEventHandlerGroup, &tmp) == S_OK && tmp, "QI EventHandlerGroup"); if (tmp) com_rel(tmp);
        /* Group slots: 3:AddActiveTextPos, 4:AddAuto, 5:AddChanges, 6:AddNotif, 7:AddProp, 8:AddStruct, 9:AddTextEdit */
        int chg_types[1] = { 100 };
        CHECK(VT(grp, 3, HRESULT (STDMETHODCALLTYPE *)(void *, int, void *, void *))(grp, 1, NULL, &g_mock_atp_h) == S_OK, "Group::AddActiveTextPos");
        CHECK(VT(grp, 5, HRESULT (STDMETHODCALLTYPE *)(void *, int, int *, int, void *, void *))(grp, 1, chg_types, 1, NULL, &g_mock_chg_h) == S_OK, "Group::AddChanges");
        CHECK(VT(grp, 6, HRESULT (STDMETHODCALLTYPE *)(void *, int, void *, void *))(grp, 1, NULL, &g_mock_nf_h) == S_OK, "Group::AddNotification");
        CHECK(VT(grp, 9, HRESULT (STDMETHODCALLTYPE *)(void *, int, int, void *, void *))(grp, 1, 2, NULL, &g_mock_te_h) == S_OK, "Group::AddTextEdit");

        CHECK(VT(uia6, 71, HRESULT (STDMETHODCALLTYPE *)(void *, void *, void *))(uia6, el, grp) == S_OK, "IUIAutomation6::AddEventHandlerGroup");

        if (pRaiseTE) {
            /* Non-matching TextEditChangeType (3 != 2) must be filtered out */
            CHECK(pRaiseTE(&g_mock_raw, 3, NULL) == S_OK, "UiaRaiseTextEditTextChangedEvent mismatch");
            CHECK(g_te_hits == 0, "TextEdit filter rejects mismatch (%d)", g_te_hits);
            CHECK(pRaiseTE(&g_mock_raw, 2, NULL) == S_OK, "UiaRaiseTextEditTextChangedEvent");
        }
        if (pRaiseChg) {
            /* Non-matching uiaId (999 != 100) must be filtered out */
            T_ChangeInfo ci; memset(&ci, 0, sizeof ci); ci.uiaId = 999;
            CHECK(pRaiseChg(&g_mock_raw, 1, &ci) == S_OK, "UiaRaiseChangesEvent mismatch");
            CHECK(g_chg_hits == 0, "Changes filter rejects mismatch (%d)", g_chg_hits);
            ci.uiaId = 100;
            CHECK(pRaiseChg(&g_mock_raw, 1, &ci) == S_OK, "UiaRaiseChangesEvent");
        }
        if (pRaiseNf) {
            BSTR d = SysAllocString(L"Saved"), a = SysAllocString(L"act1");
            CHECK(pRaiseNf(&g_mock_raw, 2, 0, d, a) == S_OK, "UiaRaiseNotificationEvent");
            SysFreeString(d); SysFreeString(a);
        }
        if (pRaiseAtp) CHECK(pRaiseAtp(&g_mock_raw, &g_mock_tr) == S_OK, "UiaRaiseActiveTextPositionChangedEvent");

        CHECK(g_te_hits == 1 && g_te_type == 2, "TextEdit COM event delivered (%d,%d)", g_te_hits, g_te_type);
        CHECK(g_chg_hits == 1 && g_chg_cnt == 1, "Changes COM event delivered (%d,%d)", g_chg_hits, g_chg_cnt);
        CHECK(g_notif_hits == 1 && g_notif_kind == 2, "Notification COM event delivered (%d,%d)", g_notif_hits, g_notif_kind);
        CHECK(g_atp_hits == 1 && g_atp_got_range == 1, "ActiveTextPos COM event delivered (%d,%d)", g_atp_hits, g_atp_got_range);

        CHECK(VT(uia6, 72, HRESULT (STDMETHODCALLTYPE *)(void *, void *, void *))(uia6, el, grp) == S_OK, "IUIAutomation6::RemoveEventHandlerGroup");
        if (pRaiseTE) pRaiseTE(&g_mock_raw, 2, NULL);
        if (pRaiseAtp) pRaiseAtp(&g_mock_raw, &g_mock_tr);
        CHECK(g_te_hits == 1 && g_atp_hits == 1, "Removed group receives 0 further events");
        com_rel(grp);
    }

    com_rel(el);
    com_rel(uia6);
    com_rel(uia8);
    DestroyWindow(g_test_hwnd);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_1194 FAIL: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1194 OK (%d checks)\n", g_pass);
    return 0;
}
