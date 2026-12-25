/*
 * Regression tests for Hunt-11 Wave 1C (combase & WinRT):
 *  - H11W-6:  WindowsPromoteStringBuffer OOB read on forged len; HSTRING_User* &
 *             WinRT string/error/TLS export pointer probing
 *  - H11W-7:  InternalUnmarshalObjRef unprobed dead TABLEWEAK AddRef & missing
 *             UnwindUndo on e.in_use across AddRef SEH/longjmp
 *  - H11W-8:  Direct3D11CaptureFramePool::CreateCaptureSession under-probes
 *             IGraphicsCaptureItem (6 vs 8 slots); StartCapture missing this-pin
 *             across guest item->get_Size
 *  - H11W-9:  MemoryBufferReference::Close & ObservableStringMap::fire_changed
 *             re-entrant this-pin + SEH/longjmp handler refcount cleanup
 *  - H11W-14: Missing UnwindUndo across guest COM calls in CompletedAsyncAction
 *             (get_Completed/Complete/put_Completed), CoCreateObjectInContext,
 *             and CoCancelCall/CoTestCancel (acquire_top_cancel_obj)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;
static void *g_noaccess = NULL;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); fflush(stdout); } \
} while (0)

static volatile DWORD g_raised = 0;
static volatile int g_expecting = 0;

static LONG WINAPI test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_expecting) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}

#define EXPECT_RAISE(code, stmt, msg) do { \
    g_raised = 0; g_expecting = 1; stmt; g_expecting = 0; \
    CHECK(g_raised == (DWORD)(code), msg); \
} while (0)

/* ================================================================== Typedefs & GUIDs */

typedef void *HSTRING_;
typedef void *HSTRING_BUFFER_;

typedef struct {
    uint32_t flags;
    uint32_t len;
    uint32_t reserved[2];
    const WCHAR *buf;
    int refs;
} FakeHstr;

typedef struct { int64_t value; } EventRegistrationToken_;
typedef struct { int32_t Width; int32_t Height; } WgcSizeInt32_;

typedef HRESULT (WINAPI *fn_WinCreateStr)(const WCHAR *, uint32_t, HSTRING_ *);
typedef HRESULT (WINAPI *fn_WinDeleteStr)(HSTRING_);
typedef const WCHAR *(WINAPI *fn_WinGetRaw)(HSTRING_, uint32_t *);
typedef HRESULT (WINAPI *fn_WinPrealloc)(uint32_t, WCHAR **, HSTRING_BUFFER_ *);
typedef HRESULT (WINAPI *fn_WinPromote)(HSTRING_BUFFER_, HSTRING_ *);
typedef HRESULT (WINAPI *fn_WinDelBuf)(HSTRING_BUFFER_);
typedef HRESULT (WINAPI *fn_WinSubstr)(HSTRING_, uint32_t, HSTRING_ *);
typedef HRESULT (WINAPI *fn_WinSubstrLen)(HSTRING_, uint32_t, uint32_t, HSTRING_ *);
typedef HRESULT (WINAPI *fn_WinTrim)(HSTRING_, HSTRING_, HSTRING_ *);
typedef ULONG   (WINAPI *fn_HstrUserSize)(ULONG *, ULONG, HSTRING_ *);
typedef unsigned char *(WINAPI *fn_HstrUserMarshal)(ULONG *, unsigned char *, HSTRING_ *);
typedef unsigned char *(WINAPI *fn_HstrUserUnmarshal)(ULONG *, unsigned char *, HSTRING_ *);
typedef void    (WINAPI *fn_HstrUserFree)(ULONG *, HSTRING_ *);
typedef HRESULT (WINAPI *fn_RoGetErrFlags)(uint32_t *);
typedef HRESULT (WINAPI *fn_RoGetServerClasses)(HSTRING_, HSTRING_ **, DWORD *);
typedef HRESULT (WINAPI *fn_InternalTlsAlloc)(void **);
typedef HRESULT (WINAPI *fn_RoInit)(int);
typedef void    (WINAPI *fn_RoUninit)(void);
typedef HRESULT (WINAPI *fn_RoGetActFactory)(HSTRING_, const GUID *, void **);
typedef HRESULT (WINAPI *fn_RoActivateInstance)(HSTRING_, void **);

typedef struct {
    DWORD  flags;
    DWORD  cPublicRefs;
    uint64_t oxid;
    uint64_t oid;
    GUID   ipid;
} STDOBJREF_T;

typedef struct {
    WORD wNumEntries;
    WORD wSecurityOffset;
    WORD aStringArray[2];
} DUALSTRINGARRAY_T;

typedef struct {
    DWORD signature;
    DWORD flags;
    GUID  iid;
    union {
        struct {
            STDOBJREF_T       std;
            DUALSTRINGARRAY_T saResAddr;
        } u_standard;
        BYTE pad[128];
    } u_objref;
} OBJREF_T;

typedef HRESULT (WINAPI *fn_InternalMarshalObjRef)(OBJREF_T *, const GUID *, IUnknown *, DWORD, DWORD, void *);
typedef HRESULT (WINAPI *fn_InternalUnmarshalObjRef)(OBJREF_T *, void **, BOOL);
typedef HRESULT (WINAPI *fn_InternalReleaseMarshalObjRef)(OBJREF_T *);
typedef HRESULT (WINAPI *fn_CoPushServiceDomain)(IUnknown *);
typedef HRESULT (WINAPI *fn_CoPopServiceDomain)(IUnknown **);
typedef HRESULT (WINAPI *fn_CoCreateObjectInContext)(IUnknown *, IUnknown *, const GUID *, void **);
typedef HRESULT (WINAPI *fn_CoSetCancelObject)(IUnknown *);
typedef HRESULT (WINAPI *fn_CoGetCancelObject)(DWORD, const GUID *, void **);

static const GUID kIID_IUnknown =
    { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IClosable =
    { 0x30d5a829, 0x7fa4, 0x4026, { 0x83, 0xbb, 0xd7, 0x5b, 0xae, 0x4e, 0xa9, 0x9e } };
static const GUID kIID_ID3D11CapFramePoolStatics =
    { 0x7784056a, 0x67aa, 0x4d53, { 0xae, 0x54, 0x10, 0x88, 0xd5, 0xa8, 0xca, 0x21 } };
static const GUID kIID_IMemoryBufferFactory =
    { 0xfbc4dd2b, 0x245b, 0x11e4, { 0xaf, 0x98, 0x68, 0x94, 0x23, 0x26, 0x0c, 0xf8 } };
static const GUID kIID_IMap_Str_Str =
    { 0xf6d1f700, 0x49c2, 0x52ae, { 0x81, 0x54, 0x82, 0x6f, 0x99, 0x08, 0x77, 0x3c } };
static const GUID kIID_IObservableMap_Str_Str =
    { 0x1e036276, 0x2f60, 0x55f6, { 0xb7, 0xf3, 0xf8, 0x60, 0x79, 0xe6, 0x90, 0x0b } };
static const GUID kIID_IThreadPoolStatics =
    { 0xb6bf67dd, 0x84bd, 0x44f8, { 0xac, 0x1c, 0x93, 0xeb, 0xcb, 0x9d, 0xba, 0x91 } };

static fn_WinCreateStr      pWinCreateStr;
static fn_WinDeleteStr      pWinDeleteStr;
static fn_WinGetRaw         pWinGetRaw;
static fn_WinPrealloc       pWinPrealloc;
static fn_WinPromote        pWinPromote;
static fn_WinDelBuf         pWinDelBuf;
static fn_WinSubstr         pWinSubstr;
static fn_WinSubstrLen      pWinSubstrLen;
static fn_WinTrim           pWinTrimStart;
static fn_WinTrim           pWinTrimEnd;
static fn_HstrUserSize      pHstrSize;
static fn_HstrUserMarshal   pHstrMarshal;
static fn_HstrUserUnmarshal pHstrUnmarshal;
static fn_HstrUserFree      pHstrFree;
static fn_RoGetErrFlags     pRoGetErrFlags;
static fn_RoGetServerClasses pRoGetServerClasses;
static fn_InternalTlsAlloc  pInternalTlsAlloc;
static fn_RoInit            pRoInit;
static fn_RoUninit          pRoUninit;
static fn_RoGetActFactory   pRoGetActFactory;
static fn_RoActivateInstance pRoActivateInstance;
static fn_InternalMarshalObjRef        pInternalMarshalObjRef;
static fn_InternalUnmarshalObjRef      pInternalUnmarshalObjRef;
static fn_InternalReleaseMarshalObjRef pInternalReleaseMarshalObjRef;
static fn_CoPushServiceDomain          pCoPushServiceDomain;
static fn_CoPopServiceDomain           pCoPopServiceDomain;
static fn_CoCreateObjectInContext      pCoCreateObjectInContext;
static fn_CoSetCancelObject            pCoSetCancelObject;
static fn_CoGetCancelObject            pCoGetCancelObject;

static HSTRING_ mk_hstr(const WCHAR *s)
{
    HSTRING_ h = NULL;
    pWinCreateStr(s, (uint32_t)wcslen(s), &h);
    return h;
}

/* ================================================================== Case 1: H11W-6 */

static void test_h11w_6(void)
{
    /* 1a. Forged HSTRING_BUFFER with huge len & boundary-crossing len */
    char *two = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(two != NULL, "H11W-6: VirtualAlloc 2 pages");
    DWORD oldp = 0;
    VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);

    FakeHstr *forged = (FakeHstr *)(two + 4096 - 64);
    memset(forged, 0, sizeof(*forged));
    forged->flags = 0x80000000u;
    forged->len = 0xFFFFFFFFu;
    forged->buf = (const WCHAR *)((char *)forged + offsetof(FakeHstr, refs) + sizeof(int));
    forged->refs = 1;

    HSTRING_ hs = (HSTRING_)(uintptr_t)0xdead;
    CHECK(pWinPromote(forged, &hs) == E_INVALIDARG && hs == NULL,
          "H11W-6: WindowsPromoteStringBuffer rejects huge forged len");

    /* Forged len that passes cap but d[len] lands in PAGE_NOACCESS */
    forged->len = 256;
    hs = (HSTRING_)(uintptr_t)0xdead;
    CHECK(pWinPromote(forged, &hs) == E_INVALIDARG && hs == NULL,
          "H11W-6: WindowsPromoteStringBuffer rejects OOB d[len] into NOACCESS");

    /* Forged h->buf != d (NOACCESS) with valid len and NUL terminator at d[len] */
    forged->len = 2;
    forged->buf = (const WCHAR *)g_noaccess;
    ((WCHAR *)((char *)forged + offsetof(FakeHstr, refs) + sizeof(int)))[2] = 0;
    hs = (HSTRING_)(uintptr_t)0xdead;
    CHECK(pWinPromote(forged, &hs) == E_INVALIDARG && hs == NULL,
          "H11W-6: WindowsPromoteStringBuffer rejects forged h->buf != d");

    /* Unwritable out pointer */
    CHECK(pWinPromote(NULL, (HSTRING_ *)g_noaccess) == E_POINTER,
          "H11W-6: WindowsPromoteStringBuffer rejects unwritable out");

    /* 1b. HSTRING_User* bad pointer probing */
    ULONG remote_flags = 0; /* MSHCTX_LOCAL */
    HSTRING_ valid = mk_hstr(L"hello");
    CHECK(valid != NULL, "H11W-6: mk_hstr valid");

    EXPECT_RAISE(0x6F4 /* RPC_X_NULL_REF_POINTER */,
                 pHstrSize(&remote_flags, 0, (HSTRING_ *)g_noaccess),
                 "H11W-6: HSTRING_UserSize NOACCESS ph raises RPC_X_NULL_REF_POINTER");
    EXPECT_RAISE(0x6F4,
                 pHstrMarshal(&remote_flags, (unsigned char *)two, (HSTRING_ *)g_noaccess),
                 "H11W-6: HSTRING_UserMarshal NOACCESS ph raises RPC_X_NULL_REF_POINTER");
    EXPECT_RAISE(0x6F7 /* RPC_X_BAD_STUB_DATA */,
                 pHstrMarshal(&remote_flags, (unsigned char *)g_noaccess, &valid),
                 "H11W-6: HSTRING_UserMarshal NOACCESS buf raises RPC_X_BAD_STUB_DATA");

    unsigned char wire[64];
    memset(wire, 0, sizeof(wire));
    unsigned char *end_m = pHstrMarshal(&remote_flags, wire, &valid);
    CHECK(end_m > wire, "H11W-6: HSTRING_UserMarshal valid");

    HSTRING_ out_u = NULL;
    EXPECT_RAISE(0x6F7,
                 pHstrUnmarshal(&remote_flags, (unsigned char *)g_noaccess, &out_u),
                 "H11W-6: HSTRING_UserUnmarshal NOACCESS buf raises RPC_X_BAD_STUB_DATA");
    EXPECT_RAISE(0x6F4,
                 pHstrUnmarshal(&remote_flags, wire, (HSTRING_ *)g_noaccess),
                 "H11W-6: HSTRING_UserUnmarshal NOACCESS ph raises RPC_X_NULL_REF_POINTER");

    pHstrFree(&remote_flags, (HSTRING_ *)g_noaccess);
    CHECK(1, "H11W-6: HSTRING_UserFree NOACCESS ph does not crash");

    /* 1c. WinRT string / error / TLS OUT pointer probing */
    WCHAR *cbuf = NULL;
    HSTRING_BUFFER_ bh = NULL;
    CHECK(pWinPrealloc(4, (WCHAR **)g_noaccess, &bh) == E_POINTER,
          "H11W-6: WindowsPreallocateStringBuffer NOACCESS char_buf");
    CHECK(pWinPrealloc(4, &cbuf, (HSTRING_BUFFER_ *)g_noaccess) == E_POINTER,
          "H11W-6: WindowsPreallocateStringBuffer NOACCESS buf_handle");

    CHECK(pWinSubstr(valid, 1, (HSTRING_ *)g_noaccess) == E_INVALIDARG,
          "H11W-6: WindowsSubstring NOACCESS out");
    CHECK(pWinSubstr((HSTRING_)g_noaccess, 0, &hs) == E_INVALIDARG,
          "H11W-6: WindowsSubstring NOACCESS s");
    CHECK(pWinSubstrLen(valid, 1, 2, (HSTRING_ *)g_noaccess) == E_INVALIDARG,
          "H11W-6: WindowsSubstringWithSpecifiedLength NOACCESS out");
    CHECK(pWinSubstrLen((HSTRING_)g_noaccess, 0, 1, &hs) == E_INVALIDARG,
          "H11W-6: WindowsSubstringWithSpecifiedLength NOACCESS s");
    CHECK(pWinTrimStart(valid, valid, (HSTRING_ *)g_noaccess) == E_INVALIDARG,
          "H11W-6: WindowsTrimStringStart NOACCESS out");
    CHECK(pWinTrimEnd(valid, valid, (HSTRING_ *)g_noaccess) == E_INVALIDARG,
          "H11W-6: WindowsTrimStringEnd NOACCESS out");

    /* Forged HSTRING with valid header but unmapped buf */
    FakeHstr bad_buf_hstr;
    memset(&bad_buf_hstr, 0, sizeof(bad_buf_hstr));
    bad_buf_hstr.flags = 1; /* HSTR_FLAG_REF */
    bad_buf_hstr.len = 4;
    bad_buf_hstr.buf = (const WCHAR *)g_noaccess;
    CHECK(pWinTrimStart((HSTRING_)&bad_buf_hstr, valid, &hs) == E_INVALIDARG,
          "H11W-6: WindowsTrimStringStart rejects forged HSTRING with NOACCESS buf");

    CHECK(pRoGetErrFlags((uint32_t *)g_noaccess) == E_POINTER,
          "H11W-6: RoGetErrorReportingFlags NOACCESS out");
    HSTRING_ *cls = NULL;
    DWORD cnt = 0;
    CHECK(pRoGetServerClasses(NULL, (HSTRING_ **)g_noaccess, &cnt) == E_POINTER,
          "H11W-6: RoGetServerActivatableClasses NOACCESS classes");
    CHECK(pRoGetServerClasses(NULL, &cls, (DWORD *)g_noaccess) == E_POINTER,
          "H11W-6: RoGetServerActivatableClasses NOACCESS count");
    CHECK(pInternalTlsAlloc((void **)g_noaccess) == E_POINTER,
          "H11W-6: InternalTlsAllocData NOACCESS out");

    pWinDeleteStr(valid);
    VirtualFree(two, 0, MEM_RELEASE);
}

/* ================================================================== Case 2: H11W-7 */

typedef struct TestUnk TestUnk;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(TestUnk *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(TestUnk *);
    ULONG   (WINAPI *Release)(TestUnk *);
} TestUnkVtbl;

struct TestUnk {
    const TestUnkVtbl *lpVtbl;
    volatile LONG refs;
    int jump_on_addref;
    int release_oref_before_jump;
    int jump_on_qi;
    OBJREF_T *oref_to_release;
    jmp_buf *jb;
};

static HRESULT WINAPI tu_qi(TestUnk *self, const GUID *riid, void **ppv)
{
    if (self->jump_on_qi) {
        self->jump_on_qi = 0;
        longjmp(*self->jb, 1);
    }
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0) {
        self->lpVtbl->AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI tu_addref(TestUnk *self)
{
    if (self->jump_on_addref) {
        self->jump_on_addref = 0;
        if (self->release_oref_before_jump && self->oref_to_release) {
            self->release_oref_before_jump = 0;
            pInternalReleaseMarshalObjRef(self->oref_to_release);
        }
        longjmp(*self->jb, 1);
    }
    return (ULONG)InterlockedIncrement(&self->refs);
}

static ULONG WINAPI tu_release(TestUnk *self)
{
    return (ULONG)InterlockedDecrement(&self->refs);
}

static const TestUnkVtbl g_tu_vtbl = { tu_qi, tu_addref, tu_release };

static void test_h11w_7(void)
{
    /* 2a. Dead TABLEWEAK object unmarshal must not crash */
    TestUnk *dead = (TestUnk *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(dead != NULL, "H11W-7: VirtualAlloc weak obj");
    dead->lpVtbl = &g_tu_vtbl;
    dead->refs = 1;

    OBJREF_T oref_weak;
    memset(&oref_weak, 0, sizeof(oref_weak));
    HRESULT hr = pInternalMarshalObjRef(&oref_weak, &kIID_IUnknown, (IUnknown *)dead,
                                        MSHLFLAGS_TABLEWEAK, MSHCTX_INPROC, NULL);
    CHECK(hr == S_OK && dead->refs == 1, "H11W-7: TABLEWEAK marshal S_OK, no strong ref");

    /* Destroy/unmap weak object */
    VirtualFree(dead, 0, MEM_RELEASE);

    void *unm = (void *)(uintptr_t)0xdead;
    hr = pInternalUnmarshalObjRef(&oref_weak, &unm, FALSE);
    CHECK(hr == CO_E_OBJNOTCONNECTED && unm == NULL,
          "H11W-7: TABLEWEAK unmarshal of unmapped obj returns CO_E_OBJNOTCONNECTED");
    CHECK(pInternalReleaseMarshalObjRef(&oref_weak) == S_OK,
          "H11W-7: TABLEWEAK release marshal S_OK");

    /* 2b. longjmp out of AddRef during TABLESTRONG unmarshal must unpin e.in_use */
    jmp_buf jb;
    TestUnk strong;
    memset(&strong, 0, sizeof(strong));
    strong.lpVtbl = &g_tu_vtbl;
    strong.refs = 1;
    strong.jb = &jb;

    OBJREF_T oref_strong;
    memset(&oref_strong, 0, sizeof(oref_strong));
    hr = pInternalMarshalObjRef(&oref_strong, &kIID_IUnknown, (IUnknown *)&strong,
                                MSHLFLAGS_TABLESTRONG, MSHCTX_INPROC, NULL);
    CHECK(hr == S_OK && strong.refs == 2, "H11W-7: TABLESTRONG marshal refs==2");

    strong.jump_on_addref = 1;
    volatile int jumped = 0;
    if (setjmp(jb) == 0) {
        void *u = NULL;
        pInternalUnmarshalObjRef(&oref_strong, &u, FALSE);
    } else {
        jumped = 1;
    }
    CHECK(jumped == 1, "H11W-7: longjmp out of TABLESTRONG AddRef");

    /* ReleaseMarshalObjRef must immediately drop the table's strong ref */
    hr = pInternalReleaseMarshalObjRef(&oref_strong);
    CHECK(hr == S_OK && strong.refs == 1,
          "H11W-7: TABLESTRONG ReleaseMarshalObjRef drops ref after AddRef unwind (e.in_use unpinned)");

    /* 2c. Concurrent-style ReleaseMarshalObjRef during AddRef + longjmp drains removed entry */
    memset(&oref_strong, 0, sizeof(oref_strong));
    hr = pInternalMarshalObjRef(&oref_strong, &kIID_IUnknown, (IUnknown *)&strong,
                                MSHLFLAGS_TABLESTRONG, MSHCTX_INPROC, NULL);
    CHECK(hr == S_OK && strong.refs == 2, "H11W-7: TABLESTRONG #2 marshal refs==2");

    strong.jump_on_addref = 1;
    strong.release_oref_before_jump = 1;
    strong.oref_to_release = &oref_strong;
    jumped = 0;
    if (setjmp(jb) == 0) {
        void *u = NULL;
        pInternalUnmarshalObjRef(&oref_strong, &u, FALSE);
    } else {
        jumped = 1;
    }
    CHECK(jumped == 1 && strong.refs == 1,
          "H11W-7: removed TABLESTRONG entry drained when AddRef unwinds");
}

/* ================================================================== Case 3: H11W-8 */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Create)(void *, void *, int32_t, int32_t, WgcSizeInt32_, void **);
} FramePoolStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Recreate)(void *, void *, int32_t, int32_t, WgcSizeInt32_);
    HRESULT (WINAPI *TryGetNextFrame)(void *, void **);
    HRESULT (WINAPI *add_FrameArrived)(void *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_FrameArrived)(void *, EventRegistrationToken_);
    HRESULT (WINAPI *CreateCaptureSession)(void *, void *, void **);
    HRESULT (WINAPI *get_DispatcherQueue)(void *, void **);
} FramePoolVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *StartCapture)(void *);
} CapSessionVtbl;

typedef struct FakeCapItem FakeCapItem;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeCapItem *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(FakeCapItem *);
    ULONG   (WINAPI *Release)(FakeCapItem *);
    HRESULT (WINAPI *GetIids)(FakeCapItem *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(FakeCapItem *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(FakeCapItem *, int *);
    HRESULT (WINAPI *get_DisplayName)(FakeCapItem *, HSTRING_ *);
    HRESULT (WINAPI *get_Size)(FakeCapItem *, WgcSizeInt32_ *);
} FakeCapItemVtbl;

struct FakeCapItem {
    const void *lpVtbl;
    volatile LONG refs;
    void *sess_to_release;
    ULONG release_ret_in_get_size;
    int got_size_called;
};

static HRESULT WINAPI fci_qi(FakeCapItem *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fci_addref(FakeCapItem *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI fci_release(FakeCapItem *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI fci_getiids(FakeCapItem *s, ULONG *c, GUID **g) { (void)s; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI fci_getname(FakeCapItem *s, HSTRING_ *n) { (void)s; if (n) *n = NULL; return S_OK; }
static HRESULT WINAPI fci_gettrust(FakeCapItem *s, int *l) { (void)s; if (l) *l = 0; return S_OK; }
static HRESULT WINAPI fci_getdisp(FakeCapItem *s, HSTRING_ *v) { (void)s; if (v) *v = NULL; return S_OK; }
static HRESULT WINAPI fci_getsize(FakeCapItem *s, WgcSizeInt32_ *v)
{
    s->got_size_called = 1;
    if (s->sess_to_release) {
        void *sess = s->sess_to_release;
        s->sess_to_release = NULL;
        s->release_ret_in_get_size = (*(CapSessionVtbl **)sess)->Release(sess);
    }
    v->Width = 320;
    v->Height = 240;
    return S_OK;
}

static const FakeCapItemVtbl g_fci_vtbl = {
    fci_qi, fci_addref, fci_release, fci_getiids, fci_getname, fci_gettrust, fci_getdisp, fci_getsize
};

static void test_h11w_8(void)
{
    HSTRING_ cls = mk_hstr(L"Windows.Graphics.Capture.Direct3D11CaptureFramePool");
    void *statics = NULL;
    HRESULT hr = pRoGetActFactory(cls, &kIID_ID3D11CapFramePoolStatics, &statics);
    pWinDeleteStr(cls);
    CHECK(hr == S_OK && statics != NULL, "H11W-8: get Direct3D11CaptureFramePoolStatics");
    if (!statics) return;

    void *pool = NULL;
    WgcSizeInt32_ sz = { 320, 240 };
    hr = (*(FramePoolStaticsVtbl **)statics)->Create(statics, NULL, 87, 2, sz, &pool);
    CHECK(hr == S_OK && pool != NULL, "H11W-8: Create frame pool");
    if (!pool) { (*(FramePoolStaticsVtbl **)statics)->Release(statics); return; }

    /* 3a. Truncated vtable: only 6 slots (IInspectable) readable, slots 6..7 in NOACCESS */
    char *two = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
    void **trunc_vtbl = (void **)(two + 4096 - 6 * sizeof(void *));
    memcpy(trunc_vtbl, &g_fci_vtbl, 6 * sizeof(void *));
    FakeCapItem trunc_item;
    memset(&trunc_item, 0, sizeof(trunc_item));
    trunc_item.lpVtbl = trunc_vtbl;
    trunc_item.refs = 1;

    void *sess = (void *)(uintptr_t)0xdead;
    hr = (*(FramePoolVtbl **)pool)->CreateCaptureSession(pool, &trunc_item, &sess);
    CHECK(hr == E_INVALIDARG && sess == NULL,
          "H11W-8: CreateCaptureSession rejects 6-slot truncated IGraphicsCaptureItem");
    if (sess && sess != (void *)(uintptr_t)0xdead) (*(CapSessionVtbl **)sess)->Release(sess);
    VirtualFree(two, 0, MEM_RELEASE);

    /* 3b. Re-entrant Release() of session inside item->get_Size() */
    FakeCapItem item;
    memset(&item, 0, sizeof(item));
    item.lpVtbl = &g_fci_vtbl;
    item.refs = 1;
    sess = NULL;
    hr = (*(FramePoolVtbl **)pool)->CreateCaptureSession(pool, &item, &sess);
    CHECK(hr == S_OK && sess != NULL && item.refs == 2, "H11W-8: CreateCaptureSession valid item");
    if (sess) {
        item.sess_to_release = sess;
        item.release_ret_in_get_size = 999;
        hr = (*(CapSessionVtbl **)sess)->StartCapture(sess);
        CHECK(hr == S_OK && item.got_size_called == 1, "H11W-8: StartCapture ran get_Size");
        CHECK(item.release_ret_in_get_size >= 1,
              "H11W-8: session stayed pinned (refs>=1) during guest get_Size");
        CHECK(item.refs == 1,
              "H11W-8: session destroyed cleanly after StartCapture returned (item.refs==1)");
    }

    (*(FramePoolVtbl **)pool)->Release(pool);
    (*(FramePoolStaticsVtbl **)statics)->Release(statics);
}

/* ================================================================== Case 4: H11W-9 */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Close)(void *);
} ClosableVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Create)(void *, uint32_t, void **);
} MemBufFactoryVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateReference)(void *, void **);
} MemBufVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Capacity)(void *, uint32_t *);
    HRESULT (WINAPI *add_Closed)(void *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_Closed)(void *, EventRegistrationToken_);
} MemBufRefVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Lookup)(void *, HSTRING_, HSTRING_ *);
    HRESULT (WINAPI *get_Size)(void *, uint32_t *);
    HRESULT (WINAPI *HasKey)(void *, HSTRING_, uint8_t *);
    HRESULT (WINAPI *GetView)(void *, void **);
    HRESULT (WINAPI *Insert)(void *, HSTRING_, HSTRING_, uint8_t *);
    HRESULT (WINAPI *Remove)(void *, HSTRING_);
    HRESULT (WINAPI *Clear)(void *);
} StringMapVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *add_MapChanged)(void *, void *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_MapChanged)(void *, EventRegistrationToken_);
} ObsMapVtbl;

typedef struct EventHandlerObj EventHandlerObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(EventHandlerObj *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(EventHandlerObj *);
    ULONG   (WINAPI *Release)(EventHandlerObj *);
    HRESULT (WINAPI *Invoke)(EventHandlerObj *, void *, void *);
} EventHandlerVtbl;

struct EventHandlerObj {
    const EventHandlerVtbl *lpVtbl;
    volatile LONG refs;
    int called;
    void *release_target;
    ULONG release_ret;
    int check_sender_alive;
    int sender_was_alive;
    int do_longjmp;
    jmp_buf *jb;
};

static HRESULT WINAPI eh_qi(EventHandlerObj *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI eh_addref(EventHandlerObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI eh_release(EventHandlerObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI eh_invoke(EventHandlerObj *s, void *sender, void *args)
{
    (void)args;
    s->called++;
    if (s->release_target) {
        void *t = s->release_target;
        s->release_target = NULL;
        s->release_ret = (*(ClosableVtbl **)t)->Release(t);
    }
    if (s->check_sender_alive && sender) {
        ULONG r1 = (*(ClosableVtbl **)sender)->AddRef(sender);
        ULONG r2 = (*(ClosableVtbl **)sender)->Release(sender);
        s->sender_was_alive = (r1 >= 2 && r2 >= 1);
    }
    if (s->do_longjmp) {
        s->do_longjmp = 0;
        longjmp(*s->jb, 1);
    }
    return S_OK;
}

static const EventHandlerVtbl g_eh_vtbl = { eh_qi, eh_addref, eh_release, eh_invoke };

static void test_h11w_9(void)
{
    /* 4a. MemoryBufferReference::Close re-entrant Release + SEH/longjmp cleanup */
    HSTRING_ cls = mk_hstr(L"Windows.Foundation.MemoryBuffer");
    void *fac = NULL;
    HRESULT hr = pRoGetActFactory(cls, &kIID_IMemoryBufferFactory, &fac);
    pWinDeleteStr(cls);
    CHECK(hr == S_OK && fac != NULL, "H11W-9: get IMemoryBufferFactory");
    if (fac) {
        void *mb = NULL;
        hr = (*(MemBufFactoryVtbl **)fac)->Create(fac, 64, &mb);
        CHECK(hr == S_OK && mb != NULL, "H11W-9: MemoryBufferFactory::Create");
        if (mb) {
            /* Subtest 1: h1 drops last caller ref to MemoryBufferReference during Close() */
            void *ref = NULL;
            hr = (*(MemBufVtbl **)mb)->CreateReference(mb, &ref);
            CHECK(hr == S_OK && ref != NULL, "H11W-9: CreateReference #1");
            if (ref) {
                void *cl = NULL;
                hr = (*(MemBufRefVtbl **)ref)->QueryInterface(ref, &kIID_IClosable, &cl);
                CHECK(hr == S_OK && cl != NULL, "H11W-9: QI IClosable #1");
                EventHandlerObj h1 = { &g_eh_vtbl, 1, 0, cl, 999, 0, 0, 0, NULL };
                EventHandlerObj h2 = { &g_eh_vtbl, 1, 0, NULL, 0, 1, 0, 0, NULL };
                EventRegistrationToken_ t1 = {0}, t2 = {0};
                (*(MemBufRefVtbl **)ref)->add_Closed(ref, &h1, &t1);
                (*(MemBufRefVtbl **)ref)->add_Closed(ref, &h2, &t2);
                /* Drop ref so cl holds the ONLY caller reference */
                (*(MemBufRefVtbl **)ref)->Release(ref);

                hr = (*(ClosableVtbl **)cl)->Close(cl);
                CHECK(hr == S_OK && h1.called == 1 && h2.called == 1,
                      "H11W-9: MemoryBufferReference::Close invoked both handlers");
                CHECK(h1.release_ret >= 1,
                      "H11W-9: MemoryBufferReference stayed pinned during Close() (refs>=1)");
                CHECK(h2.sender_was_alive == 1,
                      "H11W-9: h2 received live sender after h1 released caller ref");
                CHECK(h1.refs == 1 && h2.refs == 1,
                      "H11W-9: both MemoryBufferReference handlers released after Close()");
            }

            /* Subtest 2: h1 longjmps out of Close() — remaining handlers must still be released */
            ref = NULL;
            hr = (*(MemBufVtbl **)mb)->CreateReference(mb, &ref);
            if (ref) {
                void *cl = NULL;
                (*(MemBufRefVtbl **)ref)->QueryInterface(ref, &kIID_IClosable, &cl);
                jmp_buf jb;
                EventHandlerObj h1 = { &g_eh_vtbl, 1, 0, NULL, 0, 0, 0, 1, &jb };
                EventHandlerObj h2 = { &g_eh_vtbl, 1, 0, NULL, 0, 0, 0, 0, NULL };
                EventRegistrationToken_ t1 = {0}, t2 = {0};
                (*(MemBufRefVtbl **)ref)->add_Closed(ref, &h1, &t1);
                (*(MemBufRefVtbl **)ref)->add_Closed(ref, &h2, &t2);
                (*(MemBufRefVtbl **)ref)->Release(ref);

                volatile int jumped = 0;
                if (setjmp(jb) == 0) {
                    (*(ClosableVtbl **)cl)->Close(cl);
                } else {
                    jumped = 1;
                }
                CHECK(jumped == 1 && h1.refs == 1 && h2.refs == 1,
                      "H11W-9: MemoryBufferReference::Close releases all handlers on longjmp");
                ULONG rem = (*(ClosableVtbl **)cl)->Release(cl);
                CHECK(rem == 0, "H11W-9: MemoryBufferReference pin ref released on longjmp");
            }
            (*(MemBufVtbl **)mb)->Release(mb);
        }
        (*(MemBufFactoryVtbl **)fac)->Release(fac);
    }

    /* 4b. ObservableStringMap::fire_changed re-entrant Release + longjmp cleanup */
    cls = mk_hstr(L"Windows.Foundation.Collections.StringMap");
    void *sm_raw = NULL;
    hr = pRoActivateInstance(cls, &sm_raw);
    CHECK(hr == S_OK && sm_raw != NULL, "H11W-9: activate StringMap #1");
    if (sm_raw) {
        void *map = NULL, *obs = NULL;
        (*(StringMapVtbl **)sm_raw)->QueryInterface(sm_raw, &kIID_IMap_Str_Str, &map);
        (*(StringMapVtbl **)sm_raw)->QueryInterface(sm_raw, &kIID_IObservableMap_Str_Str, &obs);
        (*(StringMapVtbl **)sm_raw)->Release(sm_raw);

        EventHandlerObj h1 = { &g_eh_vtbl, 1, 0, map, 999, 0, 0, 0, NULL };
        EventHandlerObj h2 = { &g_eh_vtbl, 1, 0, NULL, 0, 1, 0, 0, NULL };
        EventRegistrationToken_ t1 = {0}, t2 = {0};
        (*(ObsMapVtbl **)obs)->add_MapChanged(obs, &h1, &t1);
        (*(ObsMapVtbl **)obs)->add_MapChanged(obs, &h2, &t2);
        /* Drop obs so map holds the ONLY caller reference */
        (*(ObsMapVtbl **)obs)->Release(obs);

        HSTRING_ k = mk_hstr(L"k1");
        HSTRING_ v = mk_hstr(L"v1");
        uint8_t rep = 0;
        hr = (*(StringMapVtbl **)map)->Insert(map, k, v, &rep);
        CHECK(hr == S_OK && h1.called == 1 && h2.called == 1,
              "H11W-9: StringMap::Insert fired both MapChanged handlers");
        CHECK(h1.release_ret >= 1,
              "H11W-9: ObservableStringMap stayed pinned during fire_changed (refs>=1)");
        CHECK(h2.sender_was_alive == 1,
              "H11W-9: h2 received live sender after h1 dropped last caller ref");
        CHECK(h1.refs == 1 && h2.refs == 1,
              "H11W-9: ObservableStringMap destroyed cleanly after Insert returned");
        pWinDeleteStr(k);
        pWinDeleteStr(v);
    }

    /* Subtest 2: h1 longjmps out of fire_changed — snap handler boxes must not leak */
    sm_raw = NULL;
    hr = pRoActivateInstance(cls, &sm_raw);
    pWinDeleteStr(cls);
    if (sm_raw) {
        void *map = NULL, *obs = NULL;
        (*(StringMapVtbl **)sm_raw)->QueryInterface(sm_raw, &kIID_IMap_Str_Str, &map);
        (*(StringMapVtbl **)sm_raw)->QueryInterface(sm_raw, &kIID_IObservableMap_Str_Str, &obs);
        (*(StringMapVtbl **)sm_raw)->Release(sm_raw);

        jmp_buf jb;
        EventHandlerObj h1 = { &g_eh_vtbl, 1, 0, NULL, 0, 0, 0, 1, &jb };
        EventHandlerObj h2 = { &g_eh_vtbl, 1, 0, NULL, 0, 0, 0, 0, NULL };
        EventRegistrationToken_ t1 = {0}, t2 = {0};
        (*(ObsMapVtbl **)obs)->add_MapChanged(obs, &h1, &t1);
        (*(ObsMapVtbl **)obs)->add_MapChanged(obs, &h2, &t2);
        (*(ObsMapVtbl **)obs)->Release(obs);

        HSTRING_ k = mk_hstr(L"k2");
        HSTRING_ v = mk_hstr(L"v2");
        volatile int jumped = 0;
        if (setjmp(jb) == 0) {
            uint8_t rep = 0;
            (*(StringMapVtbl **)map)->Insert(map, k, v, &rep);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "H11W-9: longjmp out of StringMap::Insert");
        ULONG rem = (*(StringMapVtbl **)map)->Release(map);
        CHECK(rem == 0 && h1.refs == 1 && h2.refs == 1,
              "H11W-9: ObservableStringMap pin & handler snap refs released on longjmp");
        pWinDeleteStr(k);
        pWinDeleteStr(v);
    }
}

/* ================================================================== Case 5: H11W-14 */

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *RunAsync)(void *, void *, void **);
} ThreadPoolStaticsVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *);
} AsyncActionVtbl;

typedef struct WorkItemObj WorkItemObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(WorkItemObj *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(WorkItemObj *);
    ULONG   (WINAPI *Release)(WorkItemObj *);
    HRESULT (WINAPI *Invoke)(WorkItemObj *, void *);
} WorkItemVtbl;

struct WorkItemObj {
    const WorkItemVtbl *lpVtbl;
    volatile LONG refs;
    HANDLE ev_started;
    HANDLE ev_release;
};

static HRESULT WINAPI wi_qi(WorkItemObj *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI wi_addref(WorkItemObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG   WINAPI wi_release(WorkItemObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI wi_invoke(WorkItemObj *s, void *op)
{
    (void)op;
    SetEvent(s->ev_started);
    WaitForSingleObject(s->ev_release, 3000);
    return S_OK;
}
static const WorkItemVtbl g_wi_vtbl = { wi_qi, wi_addref, wi_release, wi_invoke };

typedef struct ActionCompHandler ActionCompHandler;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ActionCompHandler *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ActionCompHandler *);
    ULONG   (WINAPI *Release)(ActionCompHandler *);
    HRESULT (WINAPI *Invoke)(ActionCompHandler *, void *, int32_t);
} ActionCompVtbl;

struct ActionCompHandler {
    const ActionCompVtbl *lpVtbl;
    volatile LONG refs;
    int jump_on_addref;
    jmp_buf *jb;
    HANDLE ev_done;
};

static HRESULT WINAPI ach_qi(ActionCompHandler *s, const GUID *r, void **p) { (void)s; (void)r; if (p) *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI ach_addref(ActionCompHandler *s)
{
    if (s->jump_on_addref) {
        s->jump_on_addref = 0;
        longjmp(*s->jb, 1);
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG   WINAPI ach_release(ActionCompHandler *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ach_invoke(ActionCompHandler *s, void *info, int32_t st)
{
    (void)info; (void)st;
    if (s->ev_done) SetEvent(s->ev_done);
    return S_OK;
}
static const ActionCompVtbl g_ach_vtbl = { ach_qi, ach_addref, ach_release, ach_invoke };

static void test_h11w_14(void)
{
    /* 5a. CoCreateObjectInContext must pop pObjContext on QueryInterface longjmp */
    jmp_buf jb;
    TestUnk ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.lpVtbl = &g_tu_vtbl;
    ctx.refs = 1;

    TestUnk target;
    memset(&target, 0, sizeof(target));
    target.lpVtbl = &g_tu_vtbl;
    target.refs = 1;
    target.jump_on_qi = 1;
    target.jb = &jb;

    volatile int jumped = 0;
    if (setjmp(jb) == 0) {
        void *out = NULL;
        pCoCreateObjectInContext((IUnknown *)&target, (IUnknown *)&ctx, &kIID_IUnknown, &out);
    } else {
        jumped = 1;
    }
    CHECK(jumped == 1, "H11W-14: longjmp out of CoCreateObjectInContext QI");

    IUnknown *popped = (IUnknown *)(uintptr_t)0xdead;
    HRESULT hr = pCoPopServiceDomain(&popped);
    CHECK(hr == E_UNEXPECTED && popped == NULL,
          "H11W-14: CoCreateObjectInContext popped service domain on QI unwind");
    CHECK(ctx.refs == 1, "H11W-14: CoCreateObjectInContext released pObjContext on QI unwind");
    if (popped && popped != (IUnknown *)(uintptr_t)0xdead) IUnknown_Release(popped);

    /* 5b. CompletedAsyncAction::get_Completed must unpin active_users_ on AddRef longjmp */
    HSTRING_ cls = mk_hstr(L"Windows.System.Threading.ThreadPool");
    void *tp = NULL;
    hr = pRoGetActFactory(cls, &kIID_IThreadPoolStatics, &tp);
    pWinDeleteStr(cls);
    CHECK(hr == S_OK && tp != NULL, "H11W-14: get IThreadPoolStatics");
    if (tp) {
        HANDLE ev_started = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev_release = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE ev_done    = CreateEventA(NULL, TRUE, FALSE, NULL);

        WorkItemObj wi = { &g_wi_vtbl, 1, ev_started, ev_release };
        void *action = NULL;
        hr = (*(ThreadPoolStaticsVtbl **)tp)->RunAsync(tp, &wi, &action);
        CHECK(hr == S_OK && action != NULL, "H11W-14: ThreadPool::RunAsync");
        if (action) {
            WaitForSingleObject(ev_started, 3000);

            ActionCompHandler ach = { &g_ach_vtbl, 1, 0, &jb, ev_done };
            hr = (*(AsyncActionVtbl **)action)->put_Completed(action, &ach);
            CHECK(hr == S_OK && ach.refs == 2, "H11W-14: put_Completed stored handler (refs==2)");

            /* Trigger longjmp inside get_Completed's handler->AddRef() */
            ach.jump_on_addref = 1;
            jumped = 0;
            if (setjmp(jb) == 0) {
                void *got = NULL;
                (*(AsyncActionVtbl **)action)->get_Completed(action, &got);
            } else {
                jumped = 1;
            }
            CHECK(jumped == 1, "H11W-14: longjmp out of get_Completed AddRef");

            /* Let work item finish -> Complete() must release handler_ (active_users_==0) */
            SetEvent(ev_release);
            DWORD w = WaitForSingleObject(ev_done, 3000);
            CHECK(w == WAIT_OBJECT_0, "H11W-14: CompletedAsyncAction::Complete invoked handler");

            /* Poll briefly (event-driven completion already ran Invoke; Complete releases handler_ right after) */
            for (int i = 0; i < 100 && ach.refs > 1; i++) Sleep(5);
            CHECK(ach.refs == 1,
                  "H11W-14: CompletedAsyncAction released handler_ after Complete (active_users_ unpinned)");

            void *got_after = (void *)(uintptr_t)0xdead;
            hr = (*(AsyncActionVtbl **)action)->get_Completed(action, &got_after);
            CHECK(hr == S_OK && got_after == NULL,
                  "H11W-14: get_Completed returns NULL after Complete drained handler_");
            if (got_after && got_after != (void *)(uintptr_t)0xdead)
                ((ActionCompHandler *)got_after)->lpVtbl->Release((ActionCompHandler *)got_after);

            (*(AsyncActionVtbl **)action)->Release(action);
        }
        CloseHandle(ev_started);
        CloseHandle(ev_release);
        CloseHandle(ev_done);
        (*(ThreadPoolStaticsVtbl **)tp)->Release(tp);
    }

    /* 5c. CoGetCancelObject (acquire_top_cancel_obj) must unpin in_use on AddRef longjmp */
    if (pCoSetCancelObject && pCoGetCancelObject) {
        TestUnk cancel_obj;
        memset(&cancel_obj, 0, sizeof(cancel_obj));
        cancel_obj.lpVtbl = &g_tu_vtbl;
        cancel_obj.refs = 1;
        cancel_obj.jb = &jb;

        hr = pCoSetCancelObject((IUnknown *)&cancel_obj);
        CHECK(hr == S_OK && cancel_obj.refs == 2, "H11W-14: CoSetCancelObject stored cancel_obj");

        cancel_obj.jump_on_addref = 1;
        jumped = 0;
        if (setjmp(jb) == 0) {
            void *co = NULL;
            pCoGetCancelObject(0, &kIID_IUnknown, &co);
        } else {
            jumped = 1;
        }
        CHECK(jumped == 1, "H11W-14: longjmp out of CoGetCancelObject AddRef");

        hr = pCoSetCancelObject(NULL);
        CHECK(hr == S_OK && cancel_obj.refs == 1,
              "H11W-14: CoSetCancelObject(NULL) released cancel_obj after AddRef unwind");
    }
}

int main(int argc, char **argv)
{
    int only = (argc > 1) ? atoi(argv[1]) : 0;

    g_noaccess = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);

    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary combase.dll");
    if (!cb) return 1;

    pWinCreateStr       = (fn_WinCreateStr)GetProcAddress(cb, "WindowsCreateString");
    pWinDeleteStr       = (fn_WinDeleteStr)GetProcAddress(cb, "WindowsDeleteString");
    pWinGetRaw          = (fn_WinGetRaw)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    pWinPrealloc        = (fn_WinPrealloc)GetProcAddress(cb, "WindowsPreallocateStringBuffer");
    pWinPromote         = (fn_WinPromote)GetProcAddress(cb, "WindowsPromoteStringBuffer");
    pWinDelBuf          = (fn_WinDelBuf)GetProcAddress(cb, "WindowsDeleteStringBuffer");
    pWinSubstr          = (fn_WinSubstr)GetProcAddress(cb, "WindowsSubstring");
    pWinSubstrLen       = (fn_WinSubstrLen)GetProcAddress(cb, "WindowsSubstringWithSpecifiedLength");
    pWinTrimStart       = (fn_WinTrim)GetProcAddress(cb, "WindowsTrimStringStart");
    pWinTrimEnd         = (fn_WinTrim)GetProcAddress(cb, "WindowsTrimStringEnd");
    pHstrSize           = (fn_HstrUserSize)GetProcAddress(cb, "HSTRING_UserSize");
    pHstrMarshal        = (fn_HstrUserMarshal)GetProcAddress(cb, "HSTRING_UserMarshal");
    pHstrUnmarshal      = (fn_HstrUserUnmarshal)GetProcAddress(cb, "HSTRING_UserUnmarshal");
    pHstrFree           = (fn_HstrUserFree)GetProcAddress(cb, "HSTRING_UserFree");
    pRoGetErrFlags      = (fn_RoGetErrFlags)GetProcAddress(cb, "RoGetErrorReportingFlags");
    pRoGetServerClasses = (fn_RoGetServerClasses)GetProcAddress(cb, "RoGetServerActivatableClasses");
    pInternalTlsAlloc   = (fn_InternalTlsAlloc)GetProcAddress(cb, "InternalTlsAllocData");
    pRoInit             = (fn_RoInit)GetProcAddress(cb, "RoInitialize");
    pRoUninit           = (fn_RoUninit)GetProcAddress(cb, "RoUninitialize");
    pRoGetActFactory    = (fn_RoGetActFactory)GetProcAddress(cb, "RoGetActivationFactory");
    pRoActivateInstance = (fn_RoActivateInstance)GetProcAddress(cb, "RoActivateInstance");
    pInternalMarshalObjRef        = (fn_InternalMarshalObjRef)GetProcAddress(cb, "InternalMarshalObjRef");
    pInternalUnmarshalObjRef      = (fn_InternalUnmarshalObjRef)GetProcAddress(cb, "InternalUnmarshalObjRef");
    pInternalReleaseMarshalObjRef = (fn_InternalReleaseMarshalObjRef)GetProcAddress(cb, "InternalReleaseMarshalObjRef");
    pCoPushServiceDomain          = (fn_CoPushServiceDomain)GetProcAddress(cb, "CoPushServiceDomain");
    pCoPopServiceDomain           = (fn_CoPopServiceDomain)GetProcAddress(cb, "CoPopServiceDomain");
    pCoCreateObjectInContext      = (fn_CoCreateObjectInContext)GetProcAddress(cb, "CoCreateObjectInContext");
    pCoSetCancelObject            = (fn_CoSetCancelObject)GetProcAddress(cb, "CoSetCancelObject");
    pCoGetCancelObject            = (fn_CoGetCancelObject)GetProcAddress(cb, "CoGetCancelObject");

    HRESULT rhr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(rhr), "RoInitialize(MTA)");

    if (only == 0 || only == 1) test_h11w_6();
    if (only == 0 || only == 2) test_h11w_7();
    if (only == 0 || only == 3) test_h11w_8();
    if (only == 0 || only == 4) test_h11w_9();
    if (only == 0 || only == 5) test_h11w_14();

    pRoUninit();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fail == 0) {
        printf("TEST_H11_W1C_COMBASE_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H11_W1C_COMBASE_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
