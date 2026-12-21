/* Dual-arch regression test for Wave 1436 siblings hardening E1:
 * 1. p2_launcher_ui_classes: off-lock guest pointers, tt_probe_com_iface + AppCall
 *    on SetClientSite / IFileOperation / UIAnimation, re-entrant Release without
 *    deadlock, and hostile-QI downcast immunity on UIAnimationStoryboard::AddTransition.
 * 2. p2_web_script_classes: off-lock guest pointers & COM probing/AppCall on
 *    Dictionary / RegExp / SAX / MXXMLWriter / ScriptControl / HHCtrl / ActiveScript,
 *    re-entrant Release without deadlock, valid round-trip behavior, and hostile-QI
 *    downcast immunity on ScriptDispatchObj (old IID_TT_ScriptDispatchInternal_).
 * 3. kbdlayout: French 0x40c VkKeyScanExW / MapVirtualKeyExW precedence for '^' (0x1a)
 *    and '$' (0x1b) over AltGr '9'/'4', plus US 0x0409 sanity.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #cond, GetLastError()); \
        g_fails++; \
    } \
} while (0)

static void *g_noaccess = NULL;

/* ================================================================ GUIDs */

static const GUID kCLSID_ShellNameSpace     = { 0x55136805, 0xb2de, 0x11d1, { 0xb9, 0xf2, 0x00, 0xa0, 0xc9, 0x8b, 0xc5, 0x47 } };
static const GUID kCLSID_FileOperation      = { 0x3ad05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xb8, 0x5b, 0xdb, 0x8e, 0x09 } };
static const GUID kIID_IFileOperation       = { 0x947aab5f, 0x0a5c, 0x4c13, { 0xb4, 0xd6, 0x4b, 0xf7, 0x83, 0x6f, 0xc9, 0xf8 } };
static const GUID kIID_IFileOperationProgressSink = { 0x04b0f1a7, 0x9490, 0x44bc, { 0x96, 0xe1, 0x42, 0x96, 0xa3, 0x12, 0x52, 0xe2 } };

static const GUID kCLSID_UIAnimMgr          = { 0x4c1fc63a, 0x695c, 0x47e8, { 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8 } };
static const GUID kCLSID_UIAnimTransLib     = { 0x1d6322ad, 0xaa85, 0x4ef5, { 0xa8, 0x28, 0x86, 0xd7, 0x10, 0x67, 0xd1, 0x45 } };
static const GUID kIID_IUIAnimMgr           = { 0x9169896c, 0xac8d, 0x4e7d, { 0x94, 0xe5, 0x67, 0xfa, 0x4d, 0xc2, 0xf2, 0xe8 } };
static const GUID kIID_IUIAnimTransLib      = { 0xca5a14b1, 0xd24f, 0x48b8, { 0x8f, 0xe4, 0xc7, 0x81, 0x69, 0xba, 0x95, 0x4e } };
static const GUID kIID_IUIAnimVar           = { 0x8ceeb155, 0x2849, 0x4ce5, { 0x94, 0x48, 0x91, 0xff, 0x70, 0xe1, 0xe4, 0xd9 } };
static const GUID kIID_IUIAnimTrans         = { 0xdc6ce252, 0xf731, 0x41cf, { 0xb6, 0x10, 0x61, 0x4b, 0x6c, 0xa0, 0x49, 0xad } };
static const GUID kIID_IUIAnimSb            = { 0xa8ff128f, 0x9bf9, 0x4af1, { 0x9e, 0x67, 0xe5, 0xe4, 0x10, 0xde, 0xfb, 0x84 } };

static const GUID kCLSID_Dictionary         = { 0xee09b103, 0x97e0, 0x11cf, { 0x97, 0x8f, 0x00, 0xa0, 0x24, 0x63, 0xe0, 0x6f } };
static const GUID kIID_IDictionary          = { 0x42c642c1, 0x97e1, 0x11cf, { 0x97, 0x8f, 0x00, 0xa0, 0x24, 0x63, 0xe0, 0x6f } };
static const GUID kCLSID_RegExp             = { 0x3f4daca4, 0x160d, 0x11d2, { 0xa8, 0xe9, 0x00, 0x10, 0x4b, 0x36, 0x5c, 0x9f } };
static const GUID kIID_IRegExp              = { 0x3f4daca0, 0x160d, 0x11d2, { 0xa8, 0xe9, 0x00, 0x10, 0x4b, 0x36, 0x5c, 0x9f } };
static const GUID kCLSID_ScriptControl      = { 0x0e59f1d5, 0x1fbe, 0x11d0, { 0x8f, 0xf2, 0x00, 0xa0, 0xd1, 0x00, 0x38, 0xbc } };
static const GUID kIID_IScriptControl       = { 0x0e59f1d3, 0x1fbe, 0x11d0, { 0x8f, 0xf2, 0x00, 0xa0, 0xd1, 0x00, 0x38, 0xbc } };
static const GUID kCLSID_HHCtrl             = { 0x52a2aaae, 0x085d, 0x4187, { 0x97, 0xea, 0x8c, 0x30, 0xdb, 0x99, 0x04, 0x36 } };
static const GUID kCLSID_SAXXMLReader60     = { 0x88d96a0c, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID kCLSID_SAXAttributes60    = { 0x88d96a0e, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID kCLSID_MXXMLWriter60      = { 0x88d96a0f, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const GUID kIID_ISAXXMLReader        = { 0xa4f96ed0, 0xf829, 0x476e, { 0x81, 0xc0, 0xcd, 0xc7, 0xbd, 0x2a, 0x08, 0x02 } };
static const GUID kIID_ISAXAttributes       = { 0xf078abe1, 0x45d2, 0x4832, { 0x91, 0xea, 0x44, 0x66, 0xce, 0x2f, 0x25, 0xc9 } };
static const GUID kIID_ISAXContentHandler   = { 0x1545cdfa, 0x9e4e, 0x4497, { 0xa8, 0xa4, 0x2b, 0xf7, 0xd0, 0x11, 0x2c, 0x44 } };
static const GUID kIID_IMXWriter            = { 0x4d7ff4ba, 0x1565, 0x4ea8, { 0x94, 0xe1, 0x6e, 0x72, 0x4a, 0x46, 0xf9, 0x8d } };

static const GUID kCLSID_JScript            = { 0xf414c260, 0x6ac0, 0x11cf, { 0xb6, 0xd1, 0x00, 0xaa, 0x00, 0xbb, 0xbb, 0x58 } };
static const GUID kCLSID_VBScript           = { 0xb54f3741, 0x5b07, 0x11cf, { 0xa4, 0xb0, 0x00, 0xaa, 0x00, 0x4a, 0x55, 0xe8 } };
static const GUID kCLSID_FileSystemObject   = { 0x0d43fe01, 0xf093, 0x11cf, { 0x89, 0x40, 0x00, 0xa0, 0xc9, 0x05, 0x42, 0x28 } };
static const GUID kIID_IFileSystem          = { 0x0ab5a3d0, 0xe5b6, 0x11d0, { 0xab, 0xf5, 0x00, 0xa0, 0xc9, 0x0f, 0xff, 0xc0 } };
static const GUID kIID_IDispatchEx          = { 0xa6ef9860, 0xc720, 0x11d0, { 0x93, 0x37, 0x00, 0xa0, 0xc9, 0x0d, 0xca, 0xa9 } };
static const GUID kIID_ISequentialStream    = { 0x0c733a30, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID kIID_IShellItem           = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };
static const GUID kIID_IActiveScript        = { 0xbb1a2ae1, 0xa4f9, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 } };
static const GUID kIID_IActiveScriptSite    = { 0xdb01a1e3, 0xa42b, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 } };
#ifdef _WIN64
static const GUID kIID_IActiveScriptParse   = { 0xc7ef7658, 0xe1ee, 0x480e, { 0x97, 0xea, 0xd5, 0x2c, 0xb4, 0xd7, 0x6d, 0x17 } };
#else
static const GUID kIID_IActiveScriptParse   = { 0xbb1a2ae2, 0xa4f9, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 } };
#endif

/* Former internal IIDs that hostile COM objects must NEVER be able to spoof */
static const GUID kOld_TtUIAnimVarInternal  = { 0x71a10001, 0x4840, 0x4e00, { 0x90, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 } };
static const GUID kOld_TtUIAnimTransInternal= { 0x71a10002, 0x4840, 0x4e00, { 0x90, 0x02, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 } };
static const GUID kOld_ScriptDispatchInt    = { 0x7a441a02, 0x9931, 0x4410, { 0x81, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x89 } };

/* ================================================================ Helper COM stubs */

/* Short vtable with NULL slot[2] (invalid COM object for tt_probe_com_iface(..., 3, true)) */
static void *g_null_release_vtbl[3] = { (void *)1, (void *)1, NULL };
static struct { void **lpVtbl; } g_bad_null_slot_com = { g_null_release_vtbl };

/* Valid 3-slot IUnknown (valid for 3-slot interfaces, TOO SHORT for 6/7/11/14/17-slot interfaces) */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int release_hits;
    void (*on_release)(void *ctx);
    void *ctx;
} SimpleUnk;

static HRESULT WINAPI simple_qi(void *iface, REFIID riid, void **ppv)
{
    SimpleUnk *s = (SimpleUnk *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI simple_addref(void *iface)
{
    SimpleUnk *s = (SimpleUnk *)iface;
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI simple_release(void *iface)
{
    SimpleUnk *s = (SimpleUnk *)iface;
    LONG r = InterlockedDecrement(&s->refs);
    s->release_hits++;
    if (s->on_release) s->on_release(s->ctx);
    return (ULONG)r;
}
static void *g_simple_unk_vtbl[3] = {
    (void *)simple_qi, (void *)simple_addref, (void *)simple_release
};

/* Valid 17-slot COM object (supports IFileOperationProgressSink and 14-slot ISAXContentHandler) */
static HRESULT WINAPI dummy_slot(void *iface) { (void)iface; return S_OK; }

typedef struct {
    void **lpVtbl;
    LONG refs;
    int release_hits;
    void (*on_release)(void *ctx);
    void *ctx;
} WideStub;

static HRESULT WINAPI wide_qi(void *iface, REFIID riid, void **ppv)
{
    WideStub *w = (WideStub *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) ||
        IsEqualGUID(riid, &kIID_IFileOperationProgressSink) ||
        IsEqualGUID(riid, &kIID_ISAXContentHandler)) {
        InterlockedIncrement(&w->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI wide_addref(void *iface) { return (ULONG)InterlockedIncrement(&((WideStub *)iface)->refs); }
static ULONG WINAPI wide_release(void *iface)
{
    WideStub *w = (WideStub *)iface;
    LONG r = InterlockedDecrement(&w->refs);
    w->release_hits++;
    if (w->on_release) w->on_release(w->ctx);
    return (ULONG)r;
}
static void *g_wide_vtbl[17] = {
    (void *)wide_qi, (void *)wide_addref, (void *)wide_release,
    (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot,
    (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot,
    (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot,
    (void *)dummy_slot, (void *)dummy_slot
};

/* Short 3-slot sink that claims to support IFileOperationProgressSink via QI (returns self with only 3 slots, slot[3]=NULL) */
static HRESULT WINAPI short_sink_qi(void *iface, REFIID riid, void **ppv)
{
    SimpleUnk *s = (SimpleUnk *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IFileOperationProgressSink)) {
        InterlockedIncrement(&s->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static void *g_short_sink_vtbl[17] = {
    (void *)short_sink_qi, (void *)simple_addref, (void *)simple_release,
    NULL /* missing slot 3..16 */
};

/* ================================================================ Minimal C interface vtables */

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Advise)(void *, IUnknown *, DWORD *);
    HRESULT (WINAPI *Unadvise)(void *, DWORD);
    HRESULT (WINAPI *SetOperationFlags)(void *, DWORD);
    HRESULT (WINAPI *SetProgressMessage)(void *, LPCWSTR);
    HRESULT (WINAPI *SetProgressDialog)(void *, IUnknown *);
    HRESULT (WINAPI *SetProperties)(void *, IUnknown *);
    void *pad_a[5];
    HRESULT (WINAPI *MoveItem)(void *, void *, void *, LPCWSTR, IUnknown *);
    void *pad_b[6];
    HRESULT (WINAPI *PerformOperations)(void *);
    HRESULT (WINAPI *GetAnyOperationsAborted)(void *, BOOL *);
} IFileOpVtbl_;
typedef struct { IFileOpVtbl_ *lpVtbl; } IFileOp_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetValue)(void *, double *);
    HRESULT (WINAPI *GetFinalValue)(void *, double *);
    HRESULT (WINAPI *GetPreviousValue)(void *, double *);
    HRESULT (WINAPI *GetIntegerValue)(void *, int32_t *);
    HRESULT (WINAPI *GetFinalIntegerValue)(void *, int32_t *);
    HRESULT (WINAPI *GetPreviousIntegerValue)(void *, int32_t *);
    void *pad[6];
    HRESULT (WINAPI *SetVariableChangeHandler)(void *, IUnknown *);
    HRESULT (WINAPI *SetVariableIntegerChangeHandler)(void *, IUnknown *);
} IUIAnimVarVtbl_;
typedef struct { IUIAnimVarVtbl_ *lpVtbl; } IUIAnimVar_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetInitialValue)(void *, double);
    HRESULT (WINAPI *SetInitialVelocity)(void *, double);
    HRESULT (WINAPI *IsDurationKnown)(void *);
    HRESULT (WINAPI *GetDuration)(void *, double *);
} IUIAnimTransVtbl_;
typedef struct { IUIAnimTransVtbl_ *lpVtbl; } IUIAnimTrans_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddTransition)(void *, void *, void *);
    HRESULT (WINAPI *AddKeyframeAtOffset)(void *, void *, double, void **);
    HRESULT (WINAPI *AddKeyframeAfterTransition)(void *, void *, void **);
    void *pad[11];
    HRESULT (WINAPI *GetStatus)(void *, int32_t *);
    HRESULT (WINAPI *GetElapsedTime)(void *, double *);
    HRESULT (WINAPI *SetStoryboardEventHandler)(void *, IUnknown *);
} IUIAnimSbVtbl_;
typedef struct { IUIAnimSbVtbl_ *lpVtbl; } IUIAnimSb_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateAnimationVariable)(void *, double, IUIAnimVar_ **);
    HRESULT (WINAPI *ScheduleTransition)(void *, IUIAnimVar_ *, IUIAnimTrans_ *, double);
    HRESULT (WINAPI *CreateStoryboard)(void *, IUIAnimSb_ **);
    void *pad[9];
    HRESULT (WINAPI *SetManagerEventHandler)(void *, IUnknown *);
} IUIAnimMgrVtbl_;
typedef struct { IUIAnimMgrVtbl_ *lpVtbl; } IUIAnimMgr_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateInstantaneousTransition)(void *, double, IUIAnimTrans_ **);
    HRESULT (WINAPI *CreateConstantTransition)(void *, double, IUIAnimTrans_ **);
    HRESULT (WINAPI *CreateDiscreteTransition)(void *, double, double, double, IUIAnimTrans_ **);
    HRESULT (WINAPI *CreateLinearTransition)(void *, double, double, IUIAnimTrans_ **);
} IUIAnimTransLibVtbl_;
typedef struct { IUIAnimTransLibVtbl_ *lpVtbl; } IUIAnimTransLib_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *putref_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *put_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Item)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *Add)(void *, VARIANT *, VARIANT *);
    HRESULT (WINAPI *get_Count)(void *, LONG *);
    HRESULT (WINAPI *Exists)(void *, VARIANT *, VARIANT_BOOL *);
    void *pad[5];
    HRESULT (WINAPI *put_CompareMode)(void *, LONG);
    HRESULT (WINAPI *get_CompareMode)(void *, LONG *);
} IDictVtbl_;
typedef struct { IDictVtbl_ *lpVtbl; } IDict_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *get_Pattern)(void *, BSTR *);
    HRESULT (WINAPI *put_Pattern)(void *, BSTR);
    HRESULT (WINAPI *get_IgnoreCase)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_IgnoreCase)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_Global)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_Global)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *Execute)(void *, BSTR, IDispatch **);
    HRESULT (WINAPI *Test)(void *, BSTR, VARIANT_BOOL *);
} IRegExpVtbl_;
typedef struct { IRegExpVtbl_ *lpVtbl; } IRegExp_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *get_Language)(void *, BSTR *);
    HRESULT (WINAPI *put_Language)(void *, BSTR);
    HRESULT (WINAPI *get_State)(void *, LONG *);
    HRESULT (WINAPI *put_State)(void *, LONG);
    HRESULT (WINAPI *put_SitehWnd)(void *, LONG);
    HRESULT (WINAPI *get_SitehWnd)(void *, LONG *);
    HRESULT (WINAPI *get_Timeout)(void *, LONG *);
    HRESULT (WINAPI *put_Timeout)(void *, LONG);
    HRESULT (WINAPI *get_AllowUI)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_AllowUI)(void *, VARIANT_BOOL);
} IScriptCtrlVtbl_;
typedef struct { IScriptCtrlVtbl_ *lpVtbl; } IScriptCtrl_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *getLength)(void *, int32_t *);
    HRESULT (WINAPI *getURI)(void *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getLocalName)(void *, int32_t, const WCHAR **, int32_t *);
    HRESULT (WINAPI *getQName)(void *, int32_t, const WCHAR **, int32_t *);
    void *pad[6];
    HRESULT (WINAPI *getValue)(void *, int32_t, const WCHAR **, int32_t *);
} ISAXAttrsVtbl_;
typedef struct { ISAXAttrsVtbl_ *lpVtbl; } ISAXAttrs_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *getFeature)(void *, const WCHAR *, VARIANT_BOOL *);
    HRESULT (WINAPI *putFeature)(void *, const WCHAR *, VARIANT_BOOL);
    HRESULT (WINAPI *getProperty)(void *, const WCHAR *, VARIANT *);
    HRESULT (WINAPI *putProperty)(void *, const WCHAR *, VARIANT);
    HRESULT (WINAPI *getEntityResolver)(void *, IUnknown **);
    HRESULT (WINAPI *putEntityResolver)(void *, IUnknown *);
    HRESULT (WINAPI *getContentHandler)(void *, IUnknown **);
    HRESULT (WINAPI *putContentHandler)(void *, IUnknown *);
    HRESULT (WINAPI *getDTDHandler)(void *, IUnknown **);
    HRESULT (WINAPI *putDTDHandler)(void *, IUnknown *);
    HRESULT (WINAPI *getErrorHandler)(void *, IUnknown **);
    HRESULT (WINAPI *putErrorHandler)(void *, IUnknown *);
    HRESULT (WINAPI *getBaseURL)(void *, const WCHAR **);
    HRESULT (WINAPI *putBaseURL)(void *, const WCHAR *);
    HRESULT (WINAPI *getSecureBaseURL)(void *, const WCHAR **);
    HRESULT (WINAPI *putSecureBaseURL)(void *, const WCHAR *);
    HRESULT (WINAPI *parse)(void *, VARIANT);
} ISAXXMLReaderVtbl_;
typedef struct { ISAXXMLReaderVtbl_ *lpVtbl; } ISAXXMLReader_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *put_output)(void *, VARIANT);
    HRESULT (WINAPI *get_output)(void *, VARIANT *);
    HRESULT (WINAPI *put_encoding)(void *, BSTR);
    HRESULT (WINAPI *get_encoding)(void *, BSTR *);
    HRESULT (WINAPI *put_byteOrderMark)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_byteOrderMark)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_indent)(void *, VARIANT_BOOL);
    HRESULT (WINAPI *get_indent)(void *, VARIANT_BOOL *);
} IMXWriterVtbl_;
typedef struct { IMXWriterVtbl_ *lpVtbl; } IMXWriter_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetScriptSite)(void *, void *);
    HRESULT (WINAPI *GetScriptSite)(void *, REFIID, void **);
    HRESULT (WINAPI *SetScriptState)(void *, LONG);
    HRESULT (WINAPI *GetScriptState)(void *, LONG *);
    HRESULT (WINAPI *Close)(void *);
    HRESULT (WINAPI *AddNamedItem)(void *, LPCWSTR, DWORD);
    HRESULT (WINAPI *AddTypeLib)(void *, REFGUID, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *GetScriptDispatch)(void *, LPCWSTR, IDispatch **);
} IActiveScriptVtbl_;
typedef struct { IActiveScriptVtbl_ *lpVtbl; } IActiveScript_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *putDocumentLocator)(void *, IUnknown *);
    HRESULT (WINAPI *startDocument)(void *);
    HRESULT (WINAPI *endDocument)(void *);
    HRESULT (WINAPI *startPrefixMapping)(void *, const WCHAR *, int32_t, const WCHAR *, int32_t);
    HRESULT (WINAPI *endPrefixMapping)(void *, const WCHAR *, int32_t);
    HRESULT (WINAPI *startElement)(void *, const WCHAR *, int32_t, const WCHAR *, int32_t, const WCHAR *, int32_t, void *);
    HRESULT (WINAPI *endElement)(void *, const WCHAR *, int32_t, const WCHAR *, int32_t, const WCHAR *, int32_t);
} ISAXContentHandlerVtbl_;
typedef struct { ISAXContentHandlerVtbl_ *lpVtbl; } ISAXContentHandler_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    HRESULT (WINAPI *get_Line)(void *, LONG *);
    HRESULT (WINAPI *get_Column)(void *, LONG *);
    HRESULT (WINAPI *get_AtEndOfStream)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_AtEndOfLine)(void *, VARIANT_BOOL *);
    HRESULT (WINAPI *Read)(void *, LONG, BSTR *);
    HRESULT (WINAPI *ReadLine)(void *, BSTR *);
    HRESULT (WINAPI *ReadAll)(void *, BSTR *);
    HRESULT (WINAPI *Write)(void *, BSTR);
    HRESULT (WINAPI *WriteLine)(void *, BSTR);
    HRESULT (WINAPI *WriteBlankLines)(void *, LONG);
    HRESULT (WINAPI *Skip)(void *, LONG);
    HRESULT (WINAPI *SkipLine)(void *);
    HRESULT (WINAPI *Close)(void *);
} ITextStreamVtbl_;
typedef struct { ITextStreamVtbl_ *lpVtbl; } ITextStream_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void *disp[4];
    void *pad[23];
    HRESULT (WINAPI *CreateTextFile)(void *, BSTR, VARIANT_BOOL, VARIANT_BOOL, ITextStream_ **);
    HRESULT (WINAPI *OpenTextFile)(void *, BSTR, LONG, VARIANT_BOOL, LONG, ITextStream_ **);
} IFileSystemVtbl_;
typedef struct { IFileSystemVtbl_ *lpVtbl; } IFileSystem_;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *InitNew)(void *);
    HRESULT (WINAPI *AddScriptlet)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD_PTR, ULONG, DWORD, BSTR *, EXCEPINFO *);
    HRESULT (WINAPI *ParseScriptText)(void *, LPCWSTR, LPCWSTR, IUnknown *, LPCWSTR, DWORD_PTR, ULONG, DWORD, VARIANT *, EXCEPINFO *);
} IActiveScriptParseVtbl_;
typedef struct { IActiveScriptParseVtbl_ *lpVtbl; } IActiveScriptParse_;

/* ================================================================ 1. p2_launcher_ui_classes */

static int g_reent_ole_ok = 0;
static void on_reent_ole_release(void *ctx)
{
    IOleObject *ole = (IOleObject *)ctx;
    IOleClientSite *cs = (IOleClientSite *)(uintptr_t)0xdead;
    HRESULT hr = IOleObject_GetClientSite(ole, &cs);
    if (SUCCEEDED(hr) && cs == NULL) g_reent_ole_ok = 1;
}

static int g_reent_fop_ok = 0;
static void on_reent_fop_release(void *ctx)
{
    IFileOp_ *fop = (IFileOp_ *)ctx;
    BOOL aborted = TRUE;
    HRESULT hr = fop->lpVtbl->GetAnyOperationsAborted(fop, &aborted);
    if (SUCCEEDED(hr) && aborted == FALSE) g_reent_fop_ok = 1;
}

static int g_reent_var_ok = 0;
static void on_reent_var_release(void *ctx)
{
    IUIAnimVar_ *var = (IUIAnimVar_ *)ctx;
    double v = -1.0;
    HRESULT hr = var->lpVtbl->GetValue(var, &v);
    if (SUCCEEDED(hr) && v == 42.0) g_reent_var_ok = 1;
}

/* Hostile COM object for UIAnimationStoryboard::AddTransition */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int qi_hits;
    void *forged_target; /* either fake guest buffer OR real live UIAnimation object without AddRef */
} HostileUIAnimObj;

static uint8_t g_fake_guest_struct[1024];

static HRESULT WINAPI hostile_uianim_qi(void *iface, REFIID riid, void **ppv)
{
    HostileUIAnimObj *h = (HostileUIAnimObj *)iface;
    h->qi_hits++;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kOld_TtUIAnimVarInternal) ||
        IsEqualGUID(riid, &kOld_TtUIAnimTransInternal)) {
        /* Deliberately return forged_target WITHOUT calling AddRef()! */
        *ppv = h->forged_target;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hostile_uianim_addref(void *iface) { return (ULONG)InterlockedIncrement(&((HostileUIAnimObj *)iface)->refs); }
static ULONG WINAPI hostile_uianim_release(void *iface) { return (ULONG)InterlockedDecrement(&((HostileUIAnimObj *)iface)->refs); }
static void *g_hostile_uianim_vtbl[10] = {
    (void *)hostile_uianim_qi, (void *)hostile_uianim_addref, (void *)hostile_uianim_release,
    (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot,
    (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot
};

static void test_launcher_ui_classes(void)
{
    /* 1a. ShellNameSpace IOleObject::SetClientSite bad COM ptrs + re-entrant Release */
    IOleObject *ole = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ShellNameSpace, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&ole);
    CHECK(SUCCEEDED(hr) && ole != NULL);
    if (ole) {
        CHECK(FAILED(IOleObject_SetClientSite(ole, (IOleClientSite *)g_noaccess)));
        CHECK(FAILED(IOleObject_SetClientSite(ole, (IOleClientSite *)&g_bad_null_slot_com)));
        CHECK(IOleObject_GetClientSite(ole, (IOleClientSite **)g_noaccess) == E_POINTER);

        SimpleUnk site = { g_simple_unk_vtbl, 1, 0, on_reent_ole_release, ole };
        g_reent_ole_ok = 0;
        CHECK(IOleObject_SetClientSite(ole, (IOleClientSite *)&site) == S_OK);
        CHECK(site.refs == 2);
        CHECK(IOleObject_SetClientSite(ole, NULL) == S_OK);
        CHECK(site.refs == 1 && site.release_hits == 1 && g_reent_ole_ok == 1);
        IOleObject_Release(ole);
    }

    /* 1b. FileOperation Advise/Unadvise + short-vtable sink + unmapped out-ptr + re-entrant Release */
    IFileOp_ *fop = NULL;
    hr = CoCreateInstance(&kCLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileOperation, (void **)&fop);
    CHECK(SUCCEEDED(hr) && fop != NULL);
    if (fop) {
        DWORD cookie = 0;
        CHECK(FAILED(fop->lpVtbl->Advise(fop, (IUnknown *)g_noaccess, &cookie)));
        CHECK(FAILED(fop->lpVtbl->Advise(fop, (IUnknown *)&g_bad_null_slot_com, &cookie)));
        SimpleUnk short_sink = { g_short_sink_vtbl, 1, 0, NULL, NULL };
        CHECK(FAILED(fop->lpVtbl->Advise(fop, (IUnknown *)&short_sink, &cookie)));
        CHECK(short_sink.refs == 1); /* zero ref leak on rejected short vtable */
        CHECK(fop->lpVtbl->Advise(fop, (IUnknown *)&short_sink, (DWORD *)g_noaccess) == E_POINTER);
        CHECK(FAILED(fop->lpVtbl->SetProgressDialog(fop, (IUnknown *)g_noaccess)));
        CHECK(fop->lpVtbl->GetAnyOperationsAborted(fop, (BOOL *)g_noaccess) == E_POINTER);

        WideStub good_sink = { g_wide_vtbl, 1, 0, on_reent_fop_release, fop };
        g_reent_fop_ok = 0;
        CHECK(fop->lpVtbl->Advise(fop, (IUnknown *)&good_sink, &cookie) == S_OK && cookie != 0);
        CHECK(good_sink.refs == 2);
        CHECK(fop->lpVtbl->Unadvise(fop, cookie) == S_OK);
        CHECK(good_sink.refs == 1 && good_sink.release_hits == 1 && g_reent_fop_ok == 1);
        fop->lpVtbl->Release(fop);
    }

    /* 1c. UIAnimationManager / Variable / Storyboard / TransitionLibrary + Hostile-QI downcast */
    IUIAnimMgr_ *mgr = NULL;
    IUIAnimTransLib_ *lib = NULL;
    hr = CoCreateInstance(&kCLSID_UIAnimMgr, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAnimMgr, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL);
    hr = CoCreateInstance(&kCLSID_UIAnimTransLib, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAnimTransLib, (void **)&lib);
    CHECK(SUCCEEDED(hr) && lib != NULL);
    if (mgr && lib) {
        IUIAnimVar_ *var = NULL;
        IUIAnimSb_ *sb = NULL;
        IUIAnimTrans_ *tr = NULL;
        CHECK(mgr->lpVtbl->CreateAnimationVariable(mgr, 42.0, &var) == S_OK && var != NULL);
        CHECK(mgr->lpVtbl->CreateStoryboard(mgr, &sb) == S_OK && sb != NULL);
        CHECK(lib->lpVtbl->CreateLinearTransition(lib, 1.0, 100.0, &tr) == S_OK && tr != NULL);

        if (var && sb && tr) {
            /* Bad out-pointers off-lock */
            CHECK(var->lpVtbl->GetValue(var, (double *)g_noaccess) == E_POINTER);
            CHECK(var->lpVtbl->GetIntegerValue(var, (int32_t *)g_noaccess) == E_POINTER);
            CHECK(tr->lpVtbl->GetDuration(tr, (double *)g_noaccess) == E_POINTER);
            CHECK(sb->lpVtbl->GetStatus(sb, (int32_t *)g_noaccess) == E_POINTER);
            CHECK(sb->lpVtbl->GetElapsedTime(sb, (double *)g_noaccess) == E_POINTER);
            CHECK(sb->lpVtbl->AddKeyframeAtOffset(sb, (void *)(intptr_t)-1, 0.5, (void **)g_noaccess) == E_POINTER);

            /* Bad/short-vtable COM pointers */
            CHECK(FAILED(mgr->lpVtbl->SetManagerEventHandler(mgr, (IUnknown *)g_noaccess)));
            CHECK(FAILED(var->lpVtbl->SetVariableChangeHandler(var, (IUnknown *)&g_bad_null_slot_com)));
            CHECK(FAILED(sb->lpVtbl->SetStoryboardEventHandler(sb, (IUnknown *)g_noaccess)));
            void *kf = NULL;
            SimpleUnk short_tr = { g_short_sink_vtbl, 1, 0, NULL, NULL };
            CHECK(FAILED(sb->lpVtbl->AddKeyframeAfterTransition(sb, &short_tr, &kf)));

            /* Re-entrant Release on SetVariableChangeHandler */
            SimpleUnk ch = { g_simple_unk_vtbl, 1, 0, on_reent_var_release, var };
            g_reent_var_ok = 0;
            CHECK(var->lpVtbl->SetVariableChangeHandler(var, (IUnknown *)&ch) == S_OK);
            CHECK(ch.refs == 2);
            CHECK(var->lpVtbl->SetVariableChangeHandler(var, NULL) == S_OK);
            CHECK(ch.refs == 1 && ch.release_hits == 1 && g_reent_var_ok == 1);

            /* Hostile-QI downcast (a): fake guest struct */
            memset(g_fake_guest_struct, 0xCC, sizeof(g_fake_guest_struct));
            HostileUIAnimObj h_fake_var = { g_hostile_uianim_vtbl, 1, 0, g_fake_guest_struct };
            HostileUIAnimObj h_fake_tr  = { g_hostile_uianim_vtbl, 1, 0, g_fake_guest_struct };
            CHECK(sb->lpVtbl->AddTransition(sb, &h_fake_var, tr) == E_INVALIDARG);
            CHECK(sb->lpVtbl->AddTransition(sb, var, &h_fake_tr) == E_INVALIDARG);
            CHECK(h_fake_var.qi_hits == 0 && h_fake_tr.qi_hits == 0);

            /* Hostile-QI downcast (b): real live var/trans returned WITHOUT AddRef() */
            HostileUIAnimObj h_real_var = { g_hostile_uianim_vtbl, 1, 0, var };
            HostileUIAnimObj h_real_tr  = { g_hostile_uianim_vtbl, 1, 0, tr };
            CHECK(sb->lpVtbl->AddTransition(sb, &h_real_var, tr) == E_INVALIDARG);
            CHECK(sb->lpVtbl->AddTransition(sb, var, &h_real_tr) == E_INVALIDARG);
            CHECK(h_real_var.qi_hits == 0 && h_real_tr.qi_hits == 0);

            /* Verify real var & tr refcounts are completely intact and valid AddTransition succeeds */
            CHECK(sb->lpVtbl->AddTransition(sb, var, tr) == S_OK);
            double val = 0.0;
            CHECK(var->lpVtbl->GetValue(var, &val) == S_OK && val == 42.0);
        }
        if (tr) tr->lpVtbl->Release(tr);
        if (sb) sb->lpVtbl->Release(sb);
        if (var) var->lpVtbl->Release(var);
    }
    if (lib) lib->lpVtbl->Release(lib);
    if (mgr) mgr->lpVtbl->Release(mgr);
}

/* ================================================================ 2. p2_web_script_classes */

static int g_reent_sax_ok = 0;
static void on_reent_sax_release(void *ctx)
{
    ISAXXMLReader_ *rdr = (ISAXXMLReader_ *)ctx;
    VARIANT_BOOL v = VARIANT_FALSE;
    HRESULT hr = rdr->lpVtbl->getFeature(rdr, L"http://xml.org/sax/features/namespaces", &v);
    if (SUCCEEDED(hr)) g_reent_sax_ok = 1;
}

/* Hostile IDispatch objects for ActiveScript / ScriptDispatchObj downcast immunity */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int internal_qi_hits;
    void *forged_sd; /* either fake guest struct OR real live ScriptDispatchObj* without AddRef */
} HostileScriptDisp;

static HRESULT WINAPI hsd_qi(void *iface, REFIID riid, void **ppv)
{
    HostileScriptDisp *h = (HostileScriptDisp *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &kOld_ScriptDispatchInt)) {
        h->internal_qi_hits++;
        *ppv = h->forged_sd; /* Deliberately NO AddRef()! */
        return S_OK;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&h->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hsd_addref(void *iface) { return (ULONG)InterlockedIncrement(&((HostileScriptDisp *)iface)->refs); }
static ULONG WINAPI hsd_release(void *iface) { return (ULONG)InterlockedDecrement(&((HostileScriptDisp *)iface)->refs); }
static HRESULT WINAPI hsd_gtic(void *iface, UINT *n) { (void)iface; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI hsd_gti(void *iface, UINT i, LCID l, ITypeInfo **t) { (void)iface; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI hsd_gidon(void *iface, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *ids)
{
    (void)iface; (void)r; (void)n; (void)l;
    for (UINT i = 0; i < c; i++) ids[i] = DISPID_UNKNOWN;
    return DISP_E_UNKNOWNNAME;
}
static HRESULT WINAPI hsd_invoke(void *iface, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)iface; (void)id; (void)r; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    if (res) { VariantInit(res); res->vt = VT_I4; res->lVal = 777; }
    return S_OK;
}
static void *g_hsd_vtbl[7] = {
    (void *)hsd_qi, (void *)hsd_addref, (void *)hsd_release,
    (void *)hsd_gtic, (void *)hsd_gti, (void *)hsd_gidon, (void *)hsd_invoke
};

/* Minimal 11-slot IActiveScriptSite for JScript test */
typedef struct {
    void **lpVtbl;
    LONG refs;
    IUnknown *item1;
    IUnknown *item2;
} TestScriptSite;

static HRESULT WINAPI site_qi(void *iface, REFIID riid, void **ppv)
{
    TestScriptSite *s = (TestScriptSite *)iface;
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IActiveScriptSite)) {
        InterlockedIncrement(&s->refs);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI site_addref(void *iface) { return (ULONG)InterlockedIncrement(&((TestScriptSite *)iface)->refs); }
static ULONG WINAPI site_release(void *iface) { return (ULONG)InterlockedDecrement(&((TestScriptSite *)iface)->refs); }
static HRESULT WINAPI site_get_lcid(void *iface, LCID *plcid) { (void)iface; if (plcid) *plcid = 0x0409; return S_OK; }
static HRESULT WINAPI site_get_item(void *iface, LPCWSTR name, DWORD mask, IUnknown **ppunk, ITypeInfo **ppti)
{
    TestScriptSite *s = (TestScriptSite *)iface;
    if (ppti) *ppti = NULL;
    if (!ppunk || !(mask & 1)) return E_NOTIMPL;
    if (wcscmp(name, L"hostileFake") == 0 && s->item1) { IUnknown_AddRef(s->item1); *ppunk = s->item1; return S_OK; }
    if (wcscmp(name, L"hostileReal") == 0 && s->item2) { IUnknown_AddRef(s->item2); *ppunk = s->item2; return S_OK; }
    *ppunk = NULL;
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI site_get_docver(void *iface, BSTR *v) { (void)iface; (void)v; return E_NOTIMPL; }
static HRESULT WINAPI site_on_term(void *iface, const VARIANT *r, const EXCEPINFO *e) { (void)iface; (void)r; (void)e; return S_OK; }
static HRESULT WINAPI site_on_state(void *iface, LONG st) { (void)iface; (void)st; return S_OK; }
static HRESULT WINAPI site_on_err(void *iface, IUnknown *err) { (void)iface; (void)err; return S_OK; }
static HRESULT WINAPI site_on_enter(void *iface) { (void)iface; return S_OK; }
static HRESULT WINAPI site_on_leave(void *iface) { (void)iface; return S_OK; }
static void *g_site_vtbl[11] = {
    (void *)site_qi, (void *)site_addref, (void *)site_release,
    (void *)site_get_lcid, (void *)site_get_item, (void *)site_get_docver,
    (void *)site_on_term, (void *)site_on_state, (void *)site_on_err,
    (void *)site_on_enter, (void *)site_on_leave
};

static void test_web_script_classes(void)
{
    /* 2a. Dictionary off-lock getters + round-trip */
    IDict_ *dict = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Dictionary, NULL, CLSCTX_INPROC_SERVER, &kIID_IDictionary, (void **)&dict);
    CHECK(SUCCEEDED(hr) && dict != NULL);
    if (dict) {
        CHECK(dict->lpVtbl->get_Count(dict, (LONG *)g_noaccess) == E_POINTER);
        CHECK(dict->lpVtbl->get_CompareMode(dict, (LONG *)g_noaccess) == E_POINTER);
        VARIANT k, v;
        VariantInit(&k); VariantInit(&v);
        k.vt = VT_BSTR; k.bstrVal = SysAllocString(L"alpha");
        v.vt = VT_I4;   v.lVal = 123;
        CHECK(dict->lpVtbl->Exists(dict, &k, (VARIANT_BOOL *)g_noaccess) == E_POINTER);
        CHECK(dict->lpVtbl->Add(dict, &k, &v) == S_OK);
        LONG cnt = -1;
        VARIANT_BOOL ex = VARIANT_FALSE;
        CHECK(dict->lpVtbl->get_Count(dict, &cnt) == S_OK && cnt == 1);
        CHECK(dict->lpVtbl->Exists(dict, &k, &ex) == S_OK && ex == VARIANT_TRUE);
        VariantClear(&k); VariantClear(&v);
        dict->lpVtbl->Release(dict);
    }

    /* 2b. RegExp off-lock getters + round-trip */
    IRegExp_ *re = NULL;
    hr = CoCreateInstance(&kCLSID_RegExp, NULL, CLSCTX_INPROC_SERVER, &kIID_IRegExp, (void **)&re);
    CHECK(SUCCEEDED(hr) && re != NULL);
    if (re) {
        CHECK(re->lpVtbl->get_IgnoreCase(re, (VARIANT_BOOL *)g_noaccess) == E_POINTER);
        CHECK(re->lpVtbl->get_Global(re, (VARIANT_BOOL *)g_noaccess) == E_POINTER);
        CHECK(re->lpVtbl->put_IgnoreCase(re, VARIANT_TRUE) == S_OK);
        VARIANT_BOOL ic = VARIANT_FALSE;
        CHECK(re->lpVtbl->get_IgnoreCase(re, &ic) == S_OK && ic == VARIANT_TRUE);
        BSTR pat = SysAllocString(L"hello");
        BSTR src = SysAllocString(L"HELLO");
        CHECK(re->lpVtbl->put_Pattern(re, pat) == S_OK);
        VARIANT_BOOL m = VARIANT_FALSE;
        CHECK(re->lpVtbl->Test(re, src, &m) == S_OK && m == VARIANT_TRUE);
        SysFreeString(pat); SysFreeString(src);
        re->lpVtbl->Release(re);
    }

    /* 2c. SAXAttributes / SAXXMLReader / MXXMLWriter hardening + re-entrant Release + round-trip */
    ISAXAttrs_ *attrs = NULL;
    hr = CoCreateInstance(&kCLSID_SAXAttributes60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXAttributes, (void **)&attrs);
    CHECK(SUCCEEDED(hr) && attrs != NULL);
    if (attrs) {
        CHECK(attrs->lpVtbl->getLength(attrs, (int32_t *)g_noaccess) == E_POINTER);
        CHECK(attrs->lpVtbl->getQName(attrs, 0, (const WCHAR **)g_noaccess, (int32_t *)g_noaccess) == E_POINTER);
        CHECK(attrs->lpVtbl->getValue(attrs, 0, (const WCHAR **)g_noaccess, (int32_t *)g_noaccess) == E_POINTER);
        int32_t len = -1;
        CHECK(attrs->lpVtbl->getLength(attrs, &len) == S_OK && len == 0);
        attrs->lpVtbl->Release(attrs);
    }

    ISAXXMLReader_ *rdr = NULL;
    IMXWriter_ *wrt = NULL;
    hr = CoCreateInstance(&kCLSID_SAXXMLReader60, NULL, CLSCTX_INPROC_SERVER, &kIID_ISAXXMLReader, (void **)&rdr);
    CHECK(SUCCEEDED(hr) && rdr != NULL);
    hr = CoCreateInstance(&kCLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXWriter, (void **)&wrt);
    CHECK(SUCCEEDED(hr) && wrt != NULL);
    if (rdr && wrt) {
        CHECK(rdr->lpVtbl->getFeature(rdr, L"http://xml.org/sax/features/namespaces", (VARIANT_BOOL *)g_noaccess) == E_POINTER);
        CHECK(rdr->lpVtbl->getBaseURL(rdr, (const WCHAR **)g_noaccess) == E_POINTER);
        CHECK(rdr->lpVtbl->putContentHandler(rdr, (IUnknown *)g_noaccess) == E_INVALIDARG);
        SimpleUnk short_ch = { g_short_sink_vtbl, 1, 0, NULL, NULL };
        CHECK(rdr->lpVtbl->putContentHandler(rdr, (IUnknown *)&short_ch) == E_INVALIDARG);
        CHECK(rdr->lpVtbl->putErrorHandler(rdr, (IUnknown *)&short_ch) == E_INVALIDARG);
        CHECK(wrt->lpVtbl->get_indent(wrt, (VARIANT_BOOL *)g_noaccess) == E_POINTER);
        CHECK(wrt->lpVtbl->get_byteOrderMark(wrt, (VARIANT_BOOL *)g_noaccess) == E_POINTER);
        VARIANT bad_out; VariantInit(&bad_out);
        bad_out.vt = VT_UNKNOWN; bad_out.punkVal = (IUnknown *)g_noaccess;
        CHECK(wrt->lpVtbl->put_output(wrt, bad_out) == E_INVALIDARG);

        /* Re-entrant Release when replacing SAX ContentHandler */
        WideStub ch_stub = { g_wide_vtbl, 1, 0, on_reent_sax_release, rdr };
        g_reent_sax_ok = 0;
        CHECK(rdr->lpVtbl->putContentHandler(rdr, (IUnknown *)&ch_stub) == S_OK);
        CHECK(ch_stub.refs == 2);
        CHECK(rdr->lpVtbl->putContentHandler(rdr, NULL) == S_OK);
        CHECK(ch_stub.refs == 1 && ch_stub.release_hits == 1 && g_reent_sax_ok == 1);

        /* Valid SAX -> MXXMLWriter round-trip */
        IUnknown *wrt_ch = NULL;
        CHECK(wrt->lpVtbl->QI(wrt, &kIID_ISAXContentHandler, (void **)&wrt_ch) == S_OK && wrt_ch != NULL);
        if (wrt_ch) {
            CHECK(rdr->lpVtbl->putContentHandler(rdr, wrt_ch) == S_OK);
            VARIANT inp; VariantInit(&inp);
            inp.vt = VT_BSTR; inp.bstrVal = SysAllocString(L"<root a=\"1\">ok</root>");
            CHECK(rdr->lpVtbl->parse(rdr, inp) == S_OK);
            VariantClear(&inp);
            VARIANT outv; VariantInit(&outv);
            CHECK(wrt->lpVtbl->get_output(wrt, &outv) == S_OK && outv.vt == VT_BSTR && outv.bstrVal != NULL);
            if (outv.vt == VT_BSTR && outv.bstrVal) {
                CHECK(wcsstr(outv.bstrVal, L"<root a=\"1\">ok</root>") != NULL);
            }
            VariantClear(&outv);
            IUnknown_Release(wrt_ch);
        }
    }
    if (wrt) wrt->lpVtbl->Release(wrt);
    if (rdr) rdr->lpVtbl->Release(rdr);

    /* 2d. ScriptControl (32-bit WOW64-only on Win11 26100) & HHCtrl IOleObject::SetClientSite */
#ifndef _WIN64
    IScriptCtrl_ *sc = NULL;
    hr = CoCreateInstance(&kCLSID_ScriptControl, NULL, CLSCTX_INPROC_SERVER, &kIID_IScriptControl, (void **)&sc);
    CHECK(SUCCEEDED(hr) && sc != NULL);
    if (sc) {
        CHECK(sc->lpVtbl->get_State(sc, (LONG *)g_noaccess) == E_POINTER);
        CHECK(sc->lpVtbl->get_Timeout(sc, (LONG *)g_noaccess) == E_POINTER);
        CHECK(sc->lpVtbl->get_AllowUI(sc, (VARIANT_BOOL *)g_noaccess) == E_POINTER);
        IOleObject *sc_ole = NULL;
        CHECK(sc->lpVtbl->QI(sc, &IID_IOleObject, (void **)&sc_ole) == S_OK && sc_ole != NULL);
        if (sc_ole) {
            CHECK(IOleObject_SetClientSite(sc_ole, (IOleClientSite *)g_noaccess) == E_INVALIDARG);
            CHECK(IOleObject_SetClientSite(sc_ole, (IOleClientSite *)&g_bad_null_slot_com) == E_INVALIDARG);
            SimpleUnk sc_site = { g_simple_unk_vtbl, 1, 0, on_reent_ole_release, sc_ole };
            g_reent_ole_ok = 0;
            CHECK(IOleObject_SetClientSite(sc_ole, (IOleClientSite *)&sc_site) == S_OK);
            CHECK(sc_site.refs == 2);
            CHECK(IOleObject_SetClientSite(sc_ole, NULL) == S_OK);
            CHECK(sc_site.refs == 1 && sc_site.release_hits == 1 && g_reent_ole_ok == 1);
            IOleObject_Release(sc_ole);
        }
        sc->lpVtbl->Release(sc);
    }
#endif

    IOleObject *hh_ole = NULL;
    hr = CoCreateInstance(&kCLSID_HHCtrl, NULL, CLSCTX_INPROC_SERVER, &IID_IOleObject, (void **)&hh_ole);
    CHECK(SUCCEEDED(hr) && hh_ole != NULL);
    if (SUCCEEDED(hr) && hh_ole) {
        CHECK(IOleObject_SetClientSite(hh_ole, (IOleClientSite *)g_noaccess) == E_INVALIDARG);
        CHECK(IOleObject_SetClientSite(hh_ole, (IOleClientSite *)&g_bad_null_slot_com) == E_INVALIDARG);
        IOleObject_Release(hh_ole);
    }

    /* 2e. JScript IActiveScript SetScriptSite short-vtable rejection + Hostile-QI ScriptDispatchObj downcast immunity */
    IActiveScript_ *as = NULL;
    hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, (void **)&as);
    CHECK(SUCCEEDED(hr) && as != NULL);
    if (as) {
        /* Reject unmapped and short 3-slot vtable on SetScriptSite (requires 11 slots) */
        CHECK(FAILED(as->lpVtbl->SetScriptSite(as, g_noaccess)));
        SimpleUnk short_site = { g_short_sink_vtbl, 1, 0, NULL, NULL };
        CHECK(FAILED(as->lpVtbl->SetScriptSite(as, &short_site)));
        CHECK(short_site.refs == 1);
        CHECK(as->lpVtbl->GetScriptState(as, (LONG *)g_noaccess) == E_POINTER);

        IActiveScriptParse_ *asp = NULL;
        CHECK(as->lpVtbl->QI(as, &kIID_IActiveScriptParse, (void **)&asp) == S_OK && asp != NULL);
        if (asp) {
            CHECK(asp->lpVtbl->InitNew(asp) == S_OK);
            HostileScriptDisp h_fake = { g_hsd_vtbl, 1, 0, g_fake_guest_struct };
            HostileScriptDisp h_real = { g_hsd_vtbl, 1, 0, NULL };
            TestScriptSite site = { g_site_vtbl, 1, (IUnknown *)&h_fake, (IUnknown *)&h_real };
            CHECK(as->lpVtbl->SetScriptSite(as, &site) == S_OK);

            IDispatch *real_sd = NULL;
            CHECK(as->lpVtbl->GetScriptDispatch(as, NULL, &real_sd) == S_OK && real_sd != NULL);
            h_real.forged_sd = real_sd; /* real live ScriptDispatchObj* returned WITHOUT AddRef() */

            CHECK(as->lpVtbl->AddNamedItem(as, L"hostileFake", 2 /* SCRIPTITEM_ISVISIBLE */) == S_OK);
            CHECK(as->lpVtbl->AddNamedItem(as, L"hostileReal", 2 /* SCRIPTITEM_ISVISIBLE */) == S_OK);
            CHECK(as->lpVtbl->SetScriptState(as, 1 /* SCRIPTSTATE_STARTED */) == S_OK);

            VARIANT res; VariantInit(&res);
            EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
            hr = asp->lpVtbl->ParseScriptText(
                asp,
                L"(typeof hostileFake === 'object') && !(hostileFake instanceof Object) && !(hostileReal instanceof Object) && (String(hostileFake) === '777') ? 1 : 0",
                NULL, NULL, NULL, 0, 0, 0x20 /* SCRIPTTEXT_ISEXPRESSION */, &res, &ei);
            CHECK(SUCCEEDED(hr) && res.vt == VT_I4 && res.lVal == 1);
            VariantClear(&res);

            /* Neither hostile object should EVER have been queried for IID_TT_ScriptDispatchInternal_ */
            CHECK(h_fake.internal_qi_hits == 0);
            CHECK(h_real.internal_qi_hits == 0);

            /* Verify real_sd is still alive and healthy (not UAF / double-released) */
            if (real_sd) {
                UINT tic = 99;
                CHECK(IDispatch_GetTypeInfoCount(real_sd, &tic) == S_OK && tic == 1);
                IDispatch_Release(real_sd);
            }
            CHECK(as->lpVtbl->Close(as) == S_OK);
            asp->lpVtbl->Release(asp);
        }
        as->lpVtbl->Release(as);
    }
}

/* ================================================================ 2f. Review findings 1-5 pins */

/* Finding 1a: 13-slot ISAXAttributes (slot 13 = getValue is NULL) */
typedef struct { void **lpVtbl; LONG refs; int get_len_hits; } Short13SaxAttrs;
static HRESULT WINAPI s13_qi(void *i, REFIID r, void **p) { (void)i; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI s13_ar(void *i) { return (ULONG)InterlockedIncrement(&((Short13SaxAttrs *)i)->refs); }
static ULONG WINAPI s13_rl(void *i) { return (ULONG)InterlockedDecrement(&((Short13SaxAttrs *)i)->refs); }
static HRESULT WINAPI s13_gl(void *i, int32_t *n) { ((Short13SaxAttrs *)i)->get_len_hits++; if (n) *n = 1; return S_OK; }
static void *g_short13_sax_vtbl[14] = {
    (void *)s13_qi, (void *)s13_ar, (void *)s13_rl, (void *)s13_gl,
    (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot,
    (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot,
    (void *)dummy_slot, NULL /* slot 13 getValue missing */
};

/* Finding 1b: 12-slot IDispatchEx (slots 12..13 = GetMemberName/GetNextDispID are NULL) */
typedef struct { void **lpVtbl; LONG refs; int release_hits; } Short12DispEx;
static HRESULT WINAPI s12_qi(void *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch) || IsEqualGUID(r, &kIID_IDispatchEx)) {
        InterlockedIncrement(&((Short12DispEx *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI s12_ar(void *i) { return (ULONG)InterlockedIncrement(&((Short12DispEx *)i)->refs); }
static ULONG WINAPI s12_rl(void *i) { Short12DispEx *s = (Short12DispEx *)i; s->release_hits++; return (ULONG)InterlockedDecrement(&s->refs); }
static void *g_short12_dex_vtbl[14] = {
    (void *)s12_qi, (void *)s12_ar, (void *)s12_rl,
    (void *)hsd_gtic, (void *)hsd_gti, (void *)hsd_gidon, (void *)hsd_invoke,
    (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot, (void *)dummy_slot,
    (void *)dummy_slot, NULL, NULL /* slots 12..13 missing */
};

/* Finding 3: Guest ISequentialStream for ~MXWriterObj() 0-byte trailing flush */
typedef struct { void **lpVtbl; LONG refs; int write_hits; int zero_write_hits; } GuestSeqStream;
static HRESULT WINAPI gss_qi(void *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_ISequentialStream)) {
        InterlockedIncrement(&((GuestSeqStream *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gss_ar(void *i) { return (ULONG)InterlockedIncrement(&((GuestSeqStream *)i)->refs); }
static ULONG WINAPI gss_rl(void *i) { return (ULONG)InterlockedDecrement(&((GuestSeqStream *)i)->refs); }
static HRESULT WINAPI gss_read(void *i, void *pv, ULONG cb, ULONG *r) { (void)i; (void)pv; (void)cb; if (r) *r = 0; return S_FALSE; }
static HRESULT WINAPI gss_write(void *i, const void *pv, ULONG cb, ULONG *w)
{
    GuestSeqStream *s = (GuestSeqStream *)i;
    (void)pv;
    s->write_hits++;
    if (cb == 0) s->zero_write_hits++;
    if (w) *w = cb;
    return S_OK;
}
static void *g_gss_vtbl[5] = { (void *)gss_qi, (void *)gss_ar, (void *)gss_rl, (void *)gss_read, (void *)gss_write };

/* Finding 4: Guest IShellItem for FileOperation::MoveItem -> PerformOperations dst_it guest_release */
typedef struct { void **lpVtbl; LONG refs; int release_hits; const WCHAR *path; } GuestShellItem;
static HRESULT WINAPI gsi_qi(void *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &kIID_IShellItem)) {
        InterlockedIncrement(&((GuestShellItem *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI gsi_ar(void *i) { return (ULONG)InterlockedIncrement(&((GuestShellItem *)i)->refs); }
static ULONG WINAPI gsi_rl(void *i) { GuestShellItem *g = (GuestShellItem *)i; g->release_hits++; return (ULONG)InterlockedDecrement(&g->refs); }
static HRESULT WINAPI gsi_bind(void *i, void *b, REFGUID g, REFIID r, void **p) { (void)i; (void)b; (void)g; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gsi_parent(void *i, void **p) { (void)i; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI gsi_getname(void *i, DWORD sigdn, LPWSTR *out)
{
    GuestShellItem *g = (GuestShellItem *)i;
    (void)sigdn;
    if (!out) return E_POINTER;
    size_t len = wcslen(g->path);
    LPWSTR cp = (LPWSTR)CoTaskMemAlloc((len + 1) * sizeof(WCHAR));
    if (!cp) return E_OUTOFMEMORY;
    memcpy(cp, g->path, (len + 1) * sizeof(WCHAR));
    *out = cp;
    return S_OK;
}
static HRESULT WINAPI gsi_getattrs(void *i, DWORD m, DWORD *o) { (void)i; (void)m; if (o) *o = 0; return S_OK; }
static HRESULT WINAPI gsi_cmp(void *i, void *o, DWORD h, int *r) { (void)i; (void)o; (void)h; if (r) *r = 0; return S_OK; }
static void *g_gsi_vtbl[8] = {
    (void *)gsi_qi, (void *)gsi_ar, (void *)gsi_rl,
    (void *)gsi_bind, (void *)gsi_parent, (void *)gsi_getname, (void *)gsi_getattrs, (void *)gsi_cmp
};

/* Finding 5: Partial 3-slot ITypeInfo (fails 13-slot probe) -> must be released with 0 ref leak */
typedef struct { void **lpVtbl; LONG refs; int release_hits; } Short3TypeInfo;
static HRESULT WINAPI s3ti_qi(void *i, REFIID r, void **p) { (void)i; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI s3ti_ar(void *i) { return (ULONG)InterlockedIncrement(&((Short3TypeInfo *)i)->refs); }
static ULONG WINAPI s3ti_rl(void *i) { Short3TypeInfo *t = (Short3TypeInfo *)i; t->release_hits++; return (ULONG)InterlockedDecrement(&t->refs); }
static void *g_short3_ti_vtbl[13] = { (void *)s3ti_qi, (void *)s3ti_ar, (void *)s3ti_rl, NULL };

typedef struct { void **lpVtbl; LONG refs; Short3TypeInfo *ti; } ShortTiDisp;
static HRESULT WINAPI stid_qi(void *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_IDispatch)) {
        InterlockedIncrement(&((ShortTiDisp *)i)->refs);
        *p = i;
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI stid_ar(void *i) { return (ULONG)InterlockedIncrement(&((ShortTiDisp *)i)->refs); }
static ULONG WINAPI stid_rl(void *i) { return (ULONG)InterlockedDecrement(&((ShortTiDisp *)i)->refs); }
static HRESULT WINAPI stid_gti(void *i, UINT idx, LCID l, ITypeInfo **out)
{
    ShortTiDisp *d = (ShortTiDisp *)i;
    (void)idx; (void)l;
    if (!out) return E_POINTER;
    InterlockedIncrement(&d->ti->refs);
    *out = (ITypeInfo *)d->ti;
    return S_OK;
}
static void *g_stid_vtbl[7] = {
    (void *)stid_qi, (void *)stid_ar, (void *)stid_rl,
    (void *)hsd_gtic, (void *)stid_gti, (void *)hsd_gidon, (void *)hsd_invoke
};

static void test_review_findings_1_to_5(void)
{
    /* Finding 1a + 3: 13-slot ISAXAttributes rejected + ~MXWriterObj() 0-byte flush in AppCall */
    IMXWriter_ *wrt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_MXXMLWriter60, NULL, CLSCTX_INPROC_SERVER, &kIID_IMXWriter, (void **)&wrt);
    CHECK(SUCCEEDED(hr) && wrt != NULL);
    if (wrt) {
        BSTR utf8 = SysAllocString(L"UTF-8");
        CHECK(wrt->lpVtbl->put_encoding(wrt, utf8) == S_OK);
        SysFreeString(utf8);
        GuestSeqStream gss = { g_gss_vtbl, 1, 0, 0 };
        VARIANT outv; VariantInit(&outv);
        outv.vt = VT_UNKNOWN; outv.punkVal = (IUnknown *)&gss;
        CHECK(wrt->lpVtbl->put_output(wrt, outv) == S_OK);
        CHECK(gss.refs >= 2);

        ISAXContentHandler_ *ch = NULL;
        CHECK(wrt->lpVtbl->QI(wrt, &kIID_ISAXContentHandler, (void **)&ch) == S_OK && ch != NULL);
        if (ch) {
            Short13SaxAttrs s13 = { g_short13_sax_vtbl, 1, 0 };
            CHECK(ch->lpVtbl->startDocument(ch) == S_OK);
            CHECK(ch->lpVtbl->startElement(ch, L"", 0, L"e", 1, L"e", 1, &s13) == S_OK);
            CHECK(s13.get_len_hits == 0); /* rejected by 14-slot probe before touching getLength/getValue */
            CHECK(ch->lpVtbl->endElement(ch, L"", 0, L"e", 1, L"e", 1) == S_OK);
            ch->lpVtbl->Release(ch);
        }
        wrt->lpVtbl->Release(wrt); /* triggers ~MXWriterObj() trailing 0-byte Write inside AppCall */
        CHECK(gss.refs == 1 && gss.write_hits >= 1 && gss.zero_write_hits >= 1);
    }

    /* Finding 1b: 12-slot IDispatchEx rejected by 14-slot probe during JScript for..in with 0 ref leak */
    IActiveScript_ *js = NULL;
    hr = CoCreateInstance(&kCLSID_JScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, (void **)&js);
    CHECK(SUCCEEDED(hr) && js != NULL);
    if (js) {
        IActiveScriptParse_ *jsp = NULL;
        CHECK(js->lpVtbl->QI(js, &kIID_IActiveScriptParse, (void **)&jsp) == S_OK && jsp != NULL);
        if (jsp) {
            CHECK(jsp->lpVtbl->InitNew(jsp) == S_OK);
            Short12DispEx s12 = { g_short12_dex_vtbl, 1, 0 };
            TestScriptSite site = { g_site_vtbl, 1, (IUnknown *)&s12, NULL };
            CHECK(js->lpVtbl->SetScriptSite(js, &site) == S_OK);
            CHECK(js->lpVtbl->AddNamedItem(js, L"hostileFake", 2) == S_OK);
            CHECK(js->lpVtbl->SetScriptState(js, 1) == S_OK);
            VARIANT res; VariantInit(&res);
            EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
            hr = jsp->lpVtbl->ParseScriptText(jsp, L"var c = 0; for (var k in hostileFake) c++; c;", NULL, NULL, NULL, 0, 0, 0, &res, &ei);
            CHECK(SUCCEEDED(hr));
            VariantClear(&res);
            CHECK(js->lpVtbl->Close(js) == S_OK);
            CHECK(s12.refs == 1 && s12.release_hits >= 1);
            jsp->lpVtbl->Release(jsp);
        }
        js->lpVtbl->Release(js);
    }

    /* Finding 2: TextStream get_AtEndOfStream / get_AtEndOfLine off-lock bad out-ptrs + valid reads */
    IFileSystem_ *fso = NULL;
    hr = CoCreateInstance(&kCLSID_FileSystemObject, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileSystem, (void **)&fso);
    CHECK(SUCCEEDED(hr) && fso != NULL);
    if (fso) {
        WCHAR tmpdir[MAX_PATH], tmpfile[MAX_PATH];
        CHECK(GetTempPathW(MAX_PATH, tmpdir) > 0);
        CHECK(GetTempFileNameW(tmpdir, L"t14", 0, tmpfile) != 0);
        BSTR bpath = SysAllocString(tmpfile);
        ITextStream_ *ts = NULL;
        CHECK(fso->lpVtbl->CreateTextFile(fso, bpath, VARIANT_TRUE, VARIANT_FALSE, &ts) == S_OK && ts != NULL);
        if (ts) {
            BSTR line = SysAllocString(L"ab\r\n");
            CHECK(ts->lpVtbl->Write(ts, line) == S_OK);
            SysFreeString(line);
            CHECK(ts->lpVtbl->Close(ts) == S_OK);
            ts->lpVtbl->Release(ts);
            ts = NULL;
        }
        CHECK(fso->lpVtbl->OpenTextFile(fso, bpath, 1 /* ForReading */, VARIANT_FALSE, 0, &ts) == S_OK && ts != NULL);
        if (ts) {
            CHECK(ts->lpVtbl->get_AtEndOfStream(ts, (VARIANT_BOOL *)g_noaccess) == E_POINTER);
            CHECK(ts->lpVtbl->get_AtEndOfLine(ts, (VARIANT_BOOL *)g_noaccess) == E_POINTER);
            VARIANT_BOOL eos = VARIANT_TRUE, eol = VARIANT_TRUE;
            CHECK(ts->lpVtbl->get_AtEndOfStream(ts, &eos) == S_OK && eos == VARIANT_FALSE);
            CHECK(ts->lpVtbl->get_AtEndOfLine(ts, &eol) == S_OK && eol == VARIANT_FALSE);
            CHECK(ts->lpVtbl->Close(ts) == S_OK);
            ts->lpVtbl->Release(ts);
        }
        DeleteFileW(tmpfile);
        SysFreeString(bpath);
        fso->lpVtbl->Release(fso);
    }

    /* Finding 4: FileOperation::MoveItem guest IShellItem dst_it released via guest_release */
    IFileOp_ *fop = NULL;
    hr = CoCreateInstance(&kCLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &kIID_IFileOperation, (void **)&fop);
    CHECK(SUCCEEDED(hr) && fop != NULL);
    if (fop) {
        WCHAR tmpdir[MAX_PATH], nosrc[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        swprintf(nosrc, MAX_PATH, L"%stt1436_no_such_src_file.tmp", tmpdir);
        GuestShellItem src_si = { g_gsi_vtbl, 1, 0, nosrc };
        GuestShellItem dst_si = { g_gsi_vtbl, 1, 0, tmpdir };
        CHECK(fop->lpVtbl->MoveItem(fop, &src_si, &dst_si, NULL, NULL) == S_OK);
        (void)fop->lpVtbl->PerformOperations(fop);
        fop->lpVtbl->Release(fop);
        CHECK(dst_si.refs == 1 && dst_si.release_hits >= 1);
        CHECK(src_si.refs == 1);
    }

    /* Finding 5: VBScript TypeName() partial-vtable 3-slot ITypeInfo zero ref leak */
    IActiveScript_ *vbs = NULL;
    hr = CoCreateInstance(&kCLSID_VBScript, NULL, CLSCTX_INPROC_SERVER, &kIID_IActiveScript, (void **)&vbs);
    CHECK(SUCCEEDED(hr) && vbs != NULL);
    if (vbs) {
        IActiveScriptParse_ *vbsp = NULL;
        CHECK(vbs->lpVtbl->QI(vbs, &kIID_IActiveScriptParse, (void **)&vbsp) == S_OK && vbsp != NULL);
        if (vbsp) {
            CHECK(vbsp->lpVtbl->InitNew(vbsp) == S_OK);
            Short3TypeInfo s3ti = { g_short3_ti_vtbl, 1, 0 };
            ShortTiDisp stid = { g_stid_vtbl, 1, &s3ti };
            TestScriptSite site = { g_site_vtbl, 1, (IUnknown *)&stid, NULL };
            CHECK(vbs->lpVtbl->SetScriptSite(vbs, &site) == S_OK);
            CHECK(vbs->lpVtbl->AddNamedItem(vbs, L"hostileFake", 2) == S_OK);
            CHECK(vbs->lpVtbl->SetScriptState(vbs, 1) == S_OK);
            VARIANT res; VariantInit(&res);
            EXCEPINFO ei; memset(&ei, 0, sizeof(ei));
            hr = vbsp->lpVtbl->ParseScriptText(vbsp, L"TypeName(hostileFake)", NULL, NULL, NULL, 0, 0, 0x20, &res, &ei);
            CHECK(SUCCEEDED(hr) && res.vt == VT_BSTR && res.bstrVal && wcscmp(res.bstrVal, L"Object") == 0);
            VariantClear(&res);
            CHECK(s3ti.refs == 1 && s3ti.release_hits == 1);
            CHECK(vbs->lpVtbl->Close(vbs) == S_OK);
            vbsp->lpVtbl->Release(vbsp);
        }
        vbs->lpVtbl->Release(vbs);
    }
}

/* ================================================================ 3. kbdlayout French 0x40c */

static void test_kbdlayout_fr_040c(void)
{
    HKL fr = LoadKeyboardLayoutW(L"0000040C", 0);
    CHECK(fr != NULL && LOWORD((ULONG_PTR)fr) == 0x040C);
    if (fr) {
        SHORT vk_caret = VkKeyScanExW(L'^', fr);
        SHORT vk_dollar = VkKeyScanExW(L'$', fr);
        CHECK(vk_caret != -1);
        CHECK(vk_dollar != -1);
        /* Must pick unshifted scan 0x1a / 0x1b (shift state 0), NOT AltGr '9' / Shift+AltGr '4' */
        CHECK(HIBYTE(vk_caret) == 0);
        CHECK(HIBYTE(vk_dollar) == 0);
        UINT sc_caret = MapVirtualKeyExW(LOBYTE(vk_caret), MAPVK_VK_TO_VSC, fr);
        UINT sc_dollar = MapVirtualKeyExW(LOBYTE(vk_dollar), MAPVK_VK_TO_VSC, fr);
        CHECK(sc_caret == 0x1A);
        CHECK(sc_dollar == 0x1B);
    }

    /* US 0x0409 sanity */
    HKL us = LoadKeyboardLayoutW(L"00000409", 0);
    CHECK(us != NULL && LOWORD((ULONG_PTR)us) == 0x0409);
    if (us) {
        CHECK(VkKeyScanExW(L'^', us) == 0x0136); /* Shift+6 */
        CHECK(VkKeyScanExW(L'$', us) == 0x0134); /* Shift+4 */
        CHECK(MapVirtualKeyExW('A', MAPVK_VK_TO_VSC, us) == 0x1E);
    }

    if (fr && fr != GetKeyboardLayout(0)) UnloadKeyboardLayout(fr);
    if (us && us != GetKeyboardLayout(0)) UnloadKeyboardLayout(us);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL);
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)));

    test_launcher_ui_classes();
    test_web_script_classes();
    test_review_findings_1_to_5();
    test_kbdlayout_fr_040c();

    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails) {
        printf("SIBLINGS_HARDENING_E1_1436 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("SIBLINGS_HARDENING_E1_1436 OK\n");
    return 0;
}
