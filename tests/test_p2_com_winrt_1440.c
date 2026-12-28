/*
 * Phase 2 Wave 1B (COM-1): Comprehensive dual-arch regression test for newly implemented
 * COM/WinRT methods across coremessaging.dll, windows.storage.dll, and winrt_classes_ext.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, msg, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%d]: " msg "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef void *HSTRING_;
typedef struct { INT64 value; } EventRegistrationToken_;

static HRESULT (WINAPI *pRoInitialize)(int);
static void    (WINAPI *pRoUninitialize)(void);
static HRESULT (WINAPI *pRoGetActivationFactory)(HSTRING_, REFIID, void **);
static HRESULT (WINAPI *pRoActivateInstance)(HSTRING_, IUnknown **);
static HRESULT (WINAPI *pWindowsCreateString)(const WCHAR *, UINT32, HSTRING_ *);
static HRESULT (WINAPI *pWindowsDeleteString)(HSTRING_);
static const WCHAR *(WINAPI *pWindowsGetStringRawBuffer)(HSTRING_, UINT32 *);

static HSTRING_ mk_hstr(const WCHAR *s)
{
    HSTRING_ h = NULL;
    pWindowsCreateString(s, (UINT32)wcslen(s), &h);
    return h;
}

static int hstr_eq(HSTRING_ h, const WCHAR *expected)
{
    UINT32 len = 0;
    const WCHAR *buf = pWindowsGetStringRawBuffer(h, &len);
    if (!buf) return expected[0] == 0;
    return len == (UINT32)wcslen(expected) && memcmp(buf, expected, len * sizeof(WCHAR)) == 0;
}

static const GUID IID_IActivationFactory_t = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IAsyncInfo_t = { 0x00000036, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IClosable_t = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
static const GUID IID_IDeferral_t = { 0xd6269732, 0x3b7f, 0x46a7, { 0xb4,0x0b,0x4f,0xdc,0xa2,0xa2,0xc6,0x93 } };
static const GUID IID_IAsyncAction_t = { 0x5a648006, 0x843a, 0x4da9, { 0x86,0x5b,0x9d,0x26,0xe5,0xdf,0xad,0x7b } };

/* Generic WinRT IInspectable helpers */
typedef struct IInsp IInsp;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IInsp *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IInsp *);
    ULONG   (WINAPI *Release)(IInsp *);
    HRESULT (WINAPI *GetIids)(IInsp *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IInsp *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IInsp *, int *);
} IInspVtbl;
struct IInsp { const IInspVtbl *lpVtbl; };

typedef struct IAsyncInfo_t IAsyncInfo_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsyncInfo_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsyncInfo_t *);
    ULONG   (WINAPI *Release)(IAsyncInfo_t *);
    void *pad[3];
    HRESULT (WINAPI *get_Id)(IAsyncInfo_t *, UINT32 *);
    HRESULT (WINAPI *get_Status)(IAsyncInfo_t *, INT32 *);
    HRESULT (WINAPI *get_ErrorCode)(IAsyncInfo_t *, HRESULT *);
    HRESULT (WINAPI *Cancel)(IAsyncInfo_t *);
    HRESULT (WINAPI *Close)(IAsyncInfo_t *);
} IAsyncInfoVtbl_t;
struct IAsyncInfo_t { const IAsyncInfoVtbl_t *lpVtbl; };

typedef struct IAsyncOpPtr_t IAsyncOpPtr_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsyncOpPtr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsyncOpPtr_t *);
    ULONG   (WINAPI *Release)(IAsyncOpPtr_t *);
    void *pad[3];
    HRESULT (WINAPI *put_Completed)(IAsyncOpPtr_t *, IUnknown *);
    HRESULT (WINAPI *get_Completed)(IAsyncOpPtr_t *, IUnknown **);
    HRESULT (WINAPI *GetResults)(IAsyncOpPtr_t *, void **);
} IAsyncOpPtrVtbl_t;
struct IAsyncOpPtr_t { const IAsyncOpPtrVtbl_t *lpVtbl; };

typedef struct IAsyncAct_t IAsyncAct_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAsyncAct_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAsyncAct_t *);
    ULONG   (WINAPI *Release)(IAsyncAct_t *);
    void *pad[3];
    HRESULT (WINAPI *put_Completed)(IAsyncAct_t *, IUnknown *);
    HRESULT (WINAPI *get_Completed)(IAsyncAct_t *, IUnknown **);
    HRESULT (WINAPI *GetResults)(IAsyncAct_t *);
} IAsyncActVtbl_t;
struct IAsyncAct_t { const IAsyncActVtbl_t *lpVtbl; };

/* ============================================================================
 * 1. coremessaging.dll: ShutdownStartingArgs::GetDeferral (async deferral hold)
 * ============================================================================ */
typedef struct { DWORD dwSize; int32_t threadType; int32_t apartmentType; } DQOpts_t;

typedef struct IDQ_t IDQ_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDQ_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDQ_t *);
    ULONG   (WINAPI *Release)(IDQ_t *);
    void *pad[3];
    HRESULT (WINAPI *CreateTimer)(IDQ_t *, void **);
    HRESULT (WINAPI *TryEnqueue)(IDQ_t *, IUnknown *, BYTE *);
    HRESULT (WINAPI *TryEnqueueWithPriority)(IDQ_t *, INT32, IUnknown *, BYTE *);
    HRESULT (WINAPI *add_ShutdownStarting)(IDQ_t *, IUnknown *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_ShutdownStarting)(IDQ_t *, EventRegistrationToken_);
    HRESULT (WINAPI *add_ShutdownCompleted)(IDQ_t *, IUnknown *, EventRegistrationToken_ *);
    HRESULT (WINAPI *remove_ShutdownCompleted)(IDQ_t *, EventRegistrationToken_);
} IDQVtbl_t;
struct IDQ_t { const IDQVtbl_t *lpVtbl; };

typedef struct IDQC_t IDQC_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDQC_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDQC_t *);
    ULONG   (WINAPI *Release)(IDQC_t *);
    void *pad[3];
    HRESULT (WINAPI *get_DispatcherQueue)(IDQC_t *, IDQ_t **);
    HRESULT (WINAPI *ShutdownQueueAsync)(IDQC_t *, IAsyncAct_t **);
} IDQCVtbl_t;
struct IDQC_t { const IDQCVtbl_t *lpVtbl; };

typedef struct IShutdownArgs_t IShutdownArgs_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IShutdownArgs_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IShutdownArgs_t *);
    ULONG   (WINAPI *Release)(IShutdownArgs_t *);
    void *pad[3];
    HRESULT (WINAPI *GetDeferral)(IShutdownArgs_t *, IUnknown **);
} IShutdownArgsVtbl_t;
struct IShutdownArgs_t { const IShutdownArgsVtbl_t *lpVtbl; };

typedef struct IDef_t IDef_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDef_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDef_t *);
    ULONG   (WINAPI *Release)(IDef_t *);
    HRESULT (WINAPI *GetIids)(IDef_t *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDef_t *, HSTRING_ *);
    HRESULT (WINAPI *GetTrustLevel)(IDef_t *, int *);
    HRESULT (WINAPI *Complete)(IDef_t *);
} IDefVtbl_t;
struct IDef_t { const IDefVtbl_t *lpVtbl; };

typedef struct {
    const void *lpVtbl;
    LONG refs;
    IDef_t *def;
    IShutdownArgs_t *saved_args;
    HANDLE ev_started;
    HANDLE ev_completed;
    LONG completed_count;
    HRESULT null_hr;
    int cls_ok;
    int closable_ok;
} ShutdownTestCtx;

static HRESULT WINAPI st_qi(void *self, REFIID riid, void **out) { (void)riid; *out = self; return S_OK; }
static ULONG WINAPI st_add(void *self) { return (ULONG)InterlockedIncrement(&((ShutdownTestCtx *)self)->refs); }
static ULONG WINAPI st_rel(void *self) { return (ULONG)InterlockedDecrement(&((ShutdownTestCtx *)self)->refs); }

static HRESULT WINAPI on_starting_inv(void *self, IUnknown *sender, IUnknown *args)
{
    (void)sender;
    ShutdownTestCtx *c = (ShutdownTestCtx *)self;
    IShutdownArgs_t *sa = (IShutdownArgs_t *)args;
    sa->lpVtbl->AddRef(sa);
    c->saved_args = sa;
    c->null_hr = sa->lpVtbl->GetDeferral(sa, NULL);
    IUnknown *u = NULL;
    if (SUCCEEDED(sa->lpVtbl->GetDeferral(sa, &u)) && u) {
        IDef_t *def = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(u, &IID_IDeferral_t, (void **)&def)) && def) {
            HSTRING_ rn = NULL;
            if (SUCCEEDED(def->lpVtbl->GetRuntimeClassName(def, &rn)) && rn) {
                c->cls_ok = hstr_eq(rn, L"Windows.Foundation.Deferral");
                pWindowsDeleteString(rn);
            }
            IUnknown *cl = NULL;
            if (SUCCEEDED(def->lpVtbl->QueryInterface(def, &IID_IClosable_t, (void **)&cl)) && cl) {
                c->closable_ok = 1;
                IUnknown_Release(cl);
            }
            c->def = def;
        }
        IUnknown_Release(u);
    }
    SetEvent(c->ev_started);
    return S_OK;
}
static HRESULT WINAPI on_completed_inv(void *self, IUnknown *sender, IUnknown *args)
{
    (void)sender; (void)args;
    ShutdownTestCtx *c = (ShutdownTestCtx *)self;
    InterlockedIncrement(&c->completed_count);
    SetEvent(c->ev_completed);
    return S_OK;
}
typedef struct { const void *lpVtbl; LONG ran; } SimpleWorkCb;
static HRESULT WINAPI work_cb_inv(void *self)
{
    SimpleWorkCb *cb = (SimpleWorkCb *)self;
    InterlockedIncrement(&cb->ran);
    return S_OK;
}
static ULONG WINAPI w_add(void *s) { (void)s; return 2; }
static ULONG WINAPI w_rel(void *s) { (void)s; return 1; }
static const struct { void *qi; void *add; void *rel; void *inv; } g_starting_vtbl = { st_qi, st_add, st_rel, on_starting_inv };
static const struct { void *qi; void *add; void *rel; void *inv; } g_completed_vtbl = { st_qi, st_add, st_rel, on_completed_inv };
static const struct { void *qi; void *add; void *rel; void *inv; } g_work_vtbl = { st_qi, w_add, w_rel, work_cb_inv };

static void test_coremessaging_deferral(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;
    HRESULT (WINAPI *pCreateDQC)(DQOpts_t, IDQC_t **) =
        (HRESULT (WINAPI *)(DQOpts_t, IDQC_t **))GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(pCreateDQC != NULL, "CreateDispatcherQueueController");
    if (!pCreateDQC) return;

    DQOpts_t opts = { sizeof(opts), 1 /* DEDICATED */, 2 /* STA */ };
    IDQC_t *ctrl = NULL;
    HRESULT hr = pCreateDQC(opts, &ctrl);
    CHECK(SUCCEEDED(hr) && ctrl != NULL, "CreateDispatcherQueueController hr=0x%lx", (unsigned long)hr);
    if (!ctrl) return;

    IDQ_t *dq = NULL;
    hr = ctrl->lpVtbl->get_DispatcherQueue(ctrl, &dq);
    CHECK(SUCCEEDED(hr) && dq != NULL, "get_DispatcherQueue hr=0x%lx", (unsigned long)hr);
    if (!dq) { ctrl->lpVtbl->Release(ctrl); return; }

    ShutdownTestCtx start_ctx = { &g_starting_vtbl, 1, NULL, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 0, S_OK, 0, 0 };
    ShutdownTestCtx comp_ctx  = { &g_completed_vtbl, 1, NULL, NULL, NULL, CreateEventW(NULL, TRUE, FALSE, NULL), 0, S_OK, 0, 0 };
    EventRegistrationToken_ t1 = { 0 }, t2 = { 0 };
    CHECK(SUCCEEDED(dq->lpVtbl->add_ShutdownStarting(dq, (IUnknown *)&start_ctx, &t1)), "add_ShutdownStarting");
    CHECK(SUCCEEDED(dq->lpVtbl->add_ShutdownCompleted(dq, (IUnknown *)&comp_ctx, &t2)), "add_ShutdownCompleted");

    IAsyncAct_t *act = NULL;
    hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act);
    CHECK(SUCCEEDED(hr) && act != NULL, "ShutdownQueueAsync hr=0x%lx", (unsigned long)hr);
    CHECK(WaitForSingleObject(start_ctx.ev_started, 3000) == WAIT_OBJECT_0, "ShutdownStarting fired");
    CHECK(start_ctx.null_hr == E_POINTER, "GetDeferral(NULL) == E_POINTER got 0x%lx", (unsigned long)start_ctx.null_hr);
    CHECK(start_ctx.def != NULL, "GetDeferral returned IDeferral");
    CHECK(start_ctx.cls_ok == 1, "Deferral RuntimeClassName");
    CHECK(start_ctx.closable_ok == 1, "Deferral QI IClosable");

    /* ShutdownCompleted must NOT have fired yet while deferral is held */
    CHECK(WaitForSingleObject(comp_ctx.ev_completed, 100) == WAIT_TIMEOUT, "Shutdown held while deferral active");
    CHECK(comp_ctx.completed_count == 0, "completed_count == 0 during deferral");

    /* Late GetDeferral() after ShutdownStarting handler returned must fail with E_ILLEGAL_METHOD_CALL */
    if (start_ctx.saved_args) {
        IUnknown *late_def = NULL;
        HRESULT lhr = start_ctx.saved_args->lpVtbl->GetDeferral(start_ctx.saved_args, &late_def);
        CHECK(lhr == (HRESULT)0x8000000E && late_def == NULL, "Late GetDeferral rejected hr=0x%lx", (unsigned long)lhr);
        if (late_def) IUnknown_Release(late_def);
        start_ctx.saved_args->lpVtbl->Release(start_ctx.saved_args);
        start_ctx.saved_args = NULL;
    }

    /* Work can still be enqueued while ShutdownStarting deferral is active */
    SimpleWorkCb wcb = { &g_work_vtbl, 0 };
    BYTE enq = 0;
    hr = dq->lpVtbl->TryEnqueue(dq, (IUnknown *)&wcb, &enq);
    CHECK(SUCCEEDED(hr) && enq == 1, "TryEnqueue allowed during deferral hr=0x%lx enq=%u", (unsigned long)hr, enq);

    /* Complete deferral (twice to check idempotency) */
    if (start_ctx.def) {
        CHECK(SUCCEEDED(start_ctx.def->lpVtbl->Complete(start_ctx.def)), "Deferral::Complete #1");
        CHECK(SUCCEEDED(start_ctx.def->lpVtbl->Complete(start_ctx.def)), "Deferral::Complete #2 idempotent");
        start_ctx.def->lpVtbl->Release(start_ctx.def);
    }

    CHECK(WaitForSingleObject(comp_ctx.ev_completed, 3000) == WAIT_OBJECT_0, "ShutdownCompleted fired after deferral Complete");
    CHECK(comp_ctx.completed_count == 1, "completed_count == 1");
    CHECK(wcb.ran == 1, "enqueued work ran before shutdown finished");

    if (act) act->lpVtbl->Release(act);
    dq->lpVtbl->Release(dq);
    ctrl->lpVtbl->Release(ctrl);
    CloseHandle(start_ctx.ev_started);
    CloseHandle(comp_ctx.ev_completed);
}

/* ============================================================================
 * 2. windows.storage.dll: RasRefFactory, StorageItemObj, AccessList, ShellItemArray
 * ============================================================================ */
static const GUID IID_IRasRefStatics_t = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98,0x6f,0xef,0x3b,0x1a,0x07,0xa9,0x64 } };
static const GUID IID_IRas_t           = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_IContentType_t   = { 0x97d098a5, 0x3b99, 0x4de9, { 0x88,0xa5,0xe1,0x1d,0x2f,0x50,0xc7,0x95 } };
static const GUID IID_IStorageItem_t   = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd,0xe8,0x8b,0x10,0x45,0x7a,0x7f,0x30 } };
static const GUID IID_IStorageFile_t   = { 0xfa3f6186, 0x4214, 0x428c, { 0xa6,0x4c,0x14,0xc9,0xac,0x73,0x15,0xea } };
static const GUID IID_IStorageFolder_t = { 0x72d1cb78, 0xb3ef, 0x4f75, { 0xa8,0x0b,0x6f,0xd9,0xda,0xe2,0x94,0x4b } };
static const GUID IID_IStorageStreamTx_t = { 0xf67cf363, 0xa53d, 0x4d94, { 0xae,0x2c,0x67,0x23,0x2d,0x93,0xac,0xdd } };
static const GUID IID_IBasicProps_t    = { 0xd05d55db, 0x785e, 0x4a66, { 0xbe,0x02,0x9b,0xee,0xc5,0x8a,0xea,0x81 } };
static const GUID IID_IAccessList_t    = { 0x2caff6ad, 0xde90, 0x47f5, { 0xb2,0xc3,0xdd,0x36,0xc9,0xfd,0xd4,0x53 } };
static const GUID IID_IVecView_ALE_t   = { 0x42b49b8a, 0x3014, 0x5d27, { 0x8f,0x2c,0x1e,0xf5,0xee,0x89,0xec,0x00 } };
static const GUID IID_IShellItemArray_t= { 0xb63ea76d, 0x1f85, 0x456f, { 0xa1,0x9c,0x48,0x15,0x9e,0xfa,0x85,0x8b } };
static const GUID IID_IPropDescList_t  = { 0x1f9fc1d0, 0xc39b, 0x4b26, { 0x81,0x7f,0x01,0x19,0x67,0xd3,0x44,0x0e } };
static const GUID IID_IUriFactory_t    = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84 } };

typedef struct IRasRefStatics_t IRasRefStatics_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRasRefStatics_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRasRefStatics_t *);
    ULONG   (WINAPI *Release)(IRasRefStatics_t *);
    void *pad[3];
    HRESULT (WINAPI *CreateFromFile)(IRasRefStatics_t *, IUnknown *, void **);
    HRESULT (WINAPI *CreateFromUri)(IRasRefStatics_t *, IUnknown *, void **);
    HRESULT (WINAPI *CreateFromStream)(IRasRefStatics_t *, IUnknown *, void **);
} IRasRefStaticsVtbl_t;
struct IRasRefStatics_t { const IRasRefStaticsVtbl_t *lpVtbl; };

typedef struct IRasRef_t IRasRef_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRasRef_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRasRef_t *);
    ULONG   (WINAPI *Release)(IRasRef_t *);
    void *pad[3];
    HRESULT (WINAPI *OpenReadAsync)(IRasRef_t *, IAsyncOpPtr_t **);
} IRasRefVtbl_t;
struct IRasRef_t { const IRasRefVtbl_t *lpVtbl; };

typedef struct IRas_t IRas_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRas_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRas_t *);
    ULONG   (WINAPI *Release)(IRas_t *);
    void *pad[3];
    HRESULT (WINAPI *get_Size)(IRas_t *, UINT64 *);
} IRasVtbl_t;
struct IRas_t { const IRasVtbl_t *lpVtbl; };

typedef struct IContentType_t IContentType_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IContentType_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IContentType_t *);
    ULONG   (WINAPI *Release)(IContentType_t *);
    void *pad[3];
    HRESULT (WINAPI *get_ContentType)(IContentType_t *, HSTRING_ *);
} IContentTypeVtbl_t;
struct IContentType_t { const IContentTypeVtbl_t *lpVtbl; };

typedef struct IStorageItem_t IStorageItem_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IStorageItem_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IStorageItem_t *);
    ULONG   (WINAPI *Release)(IStorageItem_t *);
    void *pad[3];
    HRESULT (WINAPI *RenameAsyncDefault)(IStorageItem_t *, HSTRING_, IAsyncAct_t **);
    HRESULT (WINAPI *RenameAsync)(IStorageItem_t *, HSTRING_, INT32, IAsyncAct_t **);
    HRESULT (WINAPI *DeleteAsyncDefault)(IStorageItem_t *, IAsyncAct_t **);
    HRESULT (WINAPI *DeleteAsync)(IStorageItem_t *, INT32, IAsyncAct_t **);
    HRESULT (WINAPI *GetBasicPropertiesAsync)(IStorageItem_t *, IAsyncOpPtr_t **);
    HRESULT (WINAPI *get_Name)(IStorageItem_t *, HSTRING_ *);
    HRESULT (WINAPI *get_Path)(IStorageItem_t *, HSTRING_ *);
    HRESULT (WINAPI *get_Attributes)(IStorageItem_t *, DWORD *);
    HRESULT (WINAPI *get_DateCreated)(IStorageItem_t *, INT64 *);
    HRESULT (WINAPI *IsOfType)(IStorageItem_t *, INT32, BYTE *);
} IStorageItemVtbl_t;
struct IStorageItem_t { const IStorageItemVtbl_t *lpVtbl; };

typedef struct IStorageFile_t IStorageFile_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IStorageFile_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IStorageFile_t *);
    ULONG   (WINAPI *Release)(IStorageFile_t *);
    void *pad[3];
    HRESULT (WINAPI *get_FileType)(IStorageFile_t *, HSTRING_ *);
    HRESULT (WINAPI *get_ContentType)(IStorageFile_t *, HSTRING_ *);
    HRESULT (WINAPI *OpenAsync)(IStorageFile_t *, INT32, IAsyncOpPtr_t **);
    HRESULT (WINAPI *OpenTransactedWriteAsync)(IStorageFile_t *, IAsyncOpPtr_t **);
} IStorageFileVtbl_t;
struct IStorageFile_t { const IStorageFileVtbl_t *lpVtbl; };

typedef struct IStorageStreamTx_t IStorageStreamTx_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IStorageStreamTx_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IStorageStreamTx_t *);
    ULONG   (WINAPI *Release)(IStorageStreamTx_t *);
    void *pad[3];
    HRESULT (WINAPI *get_Stream)(IStorageStreamTx_t *, IUnknown **);
    HRESULT (WINAPI *CommitAsync)(IStorageStreamTx_t *, IAsyncAct_t **);
} IStorageStreamTxVtbl_t;
struct IStorageStreamTx_t { const IStorageStreamTxVtbl_t *lpVtbl; };

typedef struct IClosable_t IClosable_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IClosable_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IClosable_t *);
    ULONG   (WINAPI *Release)(IClosable_t *);
    void *pad[3];
    HRESULT (WINAPI *Close)(IClosable_t *);
} IClosableVtbl_t;
struct IClosable_t { const IClosableVtbl_t *lpVtbl; };

typedef struct IBasicProps_t IBasicProps_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IBasicProps_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IBasicProps_t *);
    ULONG   (WINAPI *Release)(IBasicProps_t *);
    void *pad[3];
    HRESULT (WINAPI *get_Size)(IBasicProps_t *, UINT64 *);
    HRESULT (WINAPI *get_DateModified)(IBasicProps_t *, INT64 *);
    HRESULT (WINAPI *get_ItemDate)(IBasicProps_t *, INT64 *);
} IBasicPropsVtbl_t;
struct IBasicProps_t { const IBasicPropsVtbl_t *lpVtbl; };

typedef struct { HSTRING_ Token; HSTRING_ Metadata; } ALE_t;
typedef struct IVecViewALE_t IVecViewALE_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IVecViewALE_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IVecViewALE_t *);
    ULONG   (WINAPI *Release)(IVecViewALE_t *);
    void *pad[3];
    HRESULT (WINAPI *GetAt)(IVecViewALE_t *, UINT32, ALE_t *);
    HRESULT (WINAPI *get_Size)(IVecViewALE_t *, UINT32 *);
    HRESULT (WINAPI *IndexOf)(IVecViewALE_t *, ALE_t, UINT32 *, BYTE *);
    HRESULT (WINAPI *GetMany)(IVecViewALE_t *, UINT32, UINT32, ALE_t *, UINT32 *);
} IVecViewALEVtbl_t;
struct IVecViewALE_t { const IVecViewALEVtbl_t *lpVtbl; };

typedef struct IAccessList_t IAccessList_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAccessList_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAccessList_t *);
    ULONG   (WINAPI *Release)(IAccessList_t *);
    void *pad[3];
    HRESULT (WINAPI *AddDefault)(IAccessList_t *, IStorageItem_t *, HSTRING_ *);
    HRESULT (WINAPI *Add)(IAccessList_t *, IStorageItem_t *, HSTRING_, HSTRING_ *);
    HRESULT (WINAPI *AddOrReplaceDefault)(IAccessList_t *, HSTRING_, IStorageItem_t *);
    HRESULT (WINAPI *AddOrReplace)(IAccessList_t *, HSTRING_, IStorageItem_t *, HSTRING_);
    HRESULT (WINAPI *GetItemAsync)(IAccessList_t *, HSTRING_, IAsyncOpPtr_t **);
    HRESULT (WINAPI *GetFileAsync)(IAccessList_t *, HSTRING_, IAsyncOpPtr_t **);
    HRESULT (WINAPI *GetFolderAsync)(IAccessList_t *, HSTRING_, IAsyncOpPtr_t **);
    HRESULT (WINAPI *GetItemWithOptionsAsync)(IAccessList_t *, HSTRING_, DWORD, IAsyncOpPtr_t **);
    HRESULT (WINAPI *GetFileWithOptionsAsync)(IAccessList_t *, HSTRING_, DWORD, IAsyncOpPtr_t **);
    HRESULT (WINAPI *GetFolderWithOptionsAsync)(IAccessList_t *, HSTRING_, DWORD, IAsyncOpPtr_t **);
    HRESULT (WINAPI *Remove)(IAccessList_t *, HSTRING_);
    HRESULT (WINAPI *ContainsItem)(IAccessList_t *, HSTRING_, BYTE *);
    HRESULT (WINAPI *Clear)(IAccessList_t *);
    HRESULT (WINAPI *CheckAccess)(IAccessList_t *, IStorageItem_t *, BYTE *);
    HRESULT (WINAPI *get_Entries)(IAccessList_t *, IVecViewALE_t **);
    HRESULT (WINAPI *get_MaximumItemsAllowed)(IAccessList_t *, UINT32 *);
} IAccessListVtbl_t;
struct IAccessList_t { const IAccessListVtbl_t *lpVtbl; };

typedef struct IUriFactory_t IUriFactory_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUriFactory_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUriFactory_t *);
    ULONG   (WINAPI *Release)(IUriFactory_t *);
    void *pad[3];
    HRESULT (WINAPI *CreateUri)(IUriFactory_t *, HSTRING_, IUnknown **);
} IUriFactoryVtbl_t;
struct IUriFactory_t { const IUriFactoryVtbl_t *lpVtbl; };

typedef struct ISIA_t ISIA_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISIA_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISIA_t *);
    ULONG   (WINAPI *Release)(ISIA_t *);
    HRESULT (WINAPI *BindToHandler)(ISIA_t *, void *, const GUID *, REFIID, void **);
    HRESULT (WINAPI *GetPropertyStore)(ISIA_t *, DWORD, REFIID, void **);
    HRESULT (WINAPI *GetPropertyDescriptionList)(ISIA_t *, const void *, REFIID, void **);
} ISIAVtbl_t;
struct ISIA_t { const ISIAVtbl_t *lpVtbl; };

typedef struct IPDL_t IPDL_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPDL_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPDL_t *);
    ULONG   (WINAPI *Release)(IPDL_t *);
    HRESULT (WINAPI *GetCount)(IPDL_t *, UINT *);
} IPDLVtbl_t;
struct IPDL_t { const IPDLVtbl_t *lpVtbl; };

static void make_temp_dir(WCHAR *buf, DWORD cap)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(buf, cap, L"%stt_p2_winrt_%lu_%lu", tmp, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    CreateDirectoryW(buf, NULL);
}

static void write_file_bytes(const WCHAR *path, const char *data)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(h, data, (DWORD)strlen(data), &w, NULL);
        CloseHandle(h);
    }
}

static void test_windows_storage(void)
{
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    CHECK(hws != NULL, "LoadLibrary windows.storage.dll");
    if (!hws) return;

    HRESULT (WINAPI *pCreateFromPath)(const WCHAR *, DWORD, REFIID, void **) =
        (HRESULT (WINAPI *)(const WCHAR *, DWORD, REFIID, void **))GetProcAddress(hws, "CreateStorageItemFromPath_FullTrustCaller");
    HRESULT (WINAPI *pGetAccessList)(REFIID, void **) =
        (HRESULT (WINAPI *)(REFIID, void **))GetProcAddress(hws, "GetSystemPersistedStorageItemList");
    HRESULT (WINAPI *pCreateSIA)(IUnknown *, REFIID, void **) =
        (HRESULT (WINAPI *)(IUnknown *, REFIID, void **))GetProcAddress(hws, "CShellItemArray_CreateInstance");
    CHECK(pCreateFromPath && pGetAccessList && pCreateSIA, "windows.storage exports found");
    if (!pCreateFromPath || !pGetAccessList || !pCreateSIA) return;

    WCHAR dir[MAX_PATH], fpath[MAX_PATH], fpath2[MAX_PATH];
    make_temp_dir(dir, MAX_PATH);
    _snwprintf(fpath, MAX_PATH, L"%s\\sample.txt", dir);
    _snwprintf(fpath2, MAX_PATH, L"%s\\renamed.txt", dir);
    write_file_bytes(fpath, "HelloWinRT123");

    /* StorageItemObj: GetBasicPropertiesAsync + RasRef::CreateFromFile + AccessList + RenameAsync + DeleteAsync */
    IStorageItem_t *item = NULL;
    HRESULT hr = pCreateFromPath(fpath, 0, &IID_IStorageItem_t, (void **)&item);
    CHECK(SUCCEEDED(hr) && item != NULL, "CreateStorageItemFromPath hr=0x%lx", (unsigned long)hr);
    if (item) {
        IAsyncOpPtr_t *bpop = NULL;
        hr = item->lpVtbl->GetBasicPropertiesAsync(item, &bpop);
        CHECK(SUCCEEDED(hr) && bpop != NULL, "GetBasicPropertiesAsync hr=0x%lx", (unsigned long)hr);
        if (bpop) {
            IBasicProps_t *bp = NULL;
            hr = bpop->lpVtbl->GetResults(bpop, (void **)&bp);
            CHECK(SUCCEEDED(hr) && bp != NULL, "BasicProperties GetResults hr=0x%lx", (unsigned long)hr);
            if (bp) {
                UINT64 sz = 0; INT64 dm = 0;
                CHECK(SUCCEEDED(bp->lpVtbl->get_Size(bp, &sz)) && sz == 13, "BasicProperties size=%llu", (unsigned long long)sz);
                CHECK(SUCCEEDED(bp->lpVtbl->get_DateModified(bp, &dm)) && dm != 0, "BasicProperties DateModified!=0");
                bp->lpVtbl->Release(bp);
            }
            bpop->lpVtbl->Release(bpop);
        }

        /* RandomAccessStreamReference::CreateFromFile & CreateFromUri */
        HSTRING_ hras = mk_hstr(L"Windows.Storage.Streams.RandomAccessStreamReference");
        IRasRefStatics_t *rrs = NULL;
        hr = pRoGetActivationFactory(hras, &IID_IRasRefStatics_t, (void **)&rrs);
        pWindowsDeleteString(hras);
        CHECK(SUCCEEDED(hr) && rrs != NULL, "RasRef statics hr=0x%lx", (unsigned long)hr);
        if (rrs) {
            IRasRef_t *ref = NULL;
            CHECK(rrs->lpVtbl->CreateFromFile(rrs, NULL, (void **)&ref) == E_INVALIDARG, "CreateFromFile(NULL)");
            hr = rrs->lpVtbl->CreateFromFile(rrs, (IUnknown *)item, (void **)&ref);
            CHECK(SUCCEEDED(hr) && ref != NULL, "CreateFromFile hr=0x%lx", (unsigned long)hr);
            if (ref) {
                IAsyncOpPtr_t *oop = NULL;
                hr = ref->lpVtbl->OpenReadAsync(ref, &oop);
                CHECK(SUCCEEDED(hr) && oop != NULL, "CreateFromFile->OpenReadAsync");
                if (oop) {
                    IUnknown *stm = NULL;
                    hr = oop->lpVtbl->GetResults(oop, (void **)&stm);
                    CHECK(SUCCEEDED(hr) && stm != NULL, "CreateFromFile OpenReadAsync GetResults hr=0x%lx", (unsigned long)hr);
                    if (stm) {
                        IRas_t *ras = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface(stm, &IID_IRas_t, (void **)&ras)) && ras) {
                            UINT64 s = 0;
                            CHECK(SUCCEEDED(ras->lpVtbl->get_Size(ras, &s)) && s == 13, "CreateFromFile stream size=%llu", (unsigned long long)s);
                            ras->lpVtbl->Release(ras);
                        }
                        IContentType_t *ct = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface(stm, &IID_IContentType_t, (void **)&ct)) && ct) {
                            HSTRING_ hct = NULL;
                            CHECK(SUCCEEDED(ct->lpVtbl->get_ContentType(ct, &hct)) && hstr_eq(hct, L"text/plain"), "ContentType=text/plain");
                            if (hct) pWindowsDeleteString(hct);
                            ct->lpVtbl->Release(ct);
                        }
                        IUnknown_Release(stm);
                    }
                    oop->lpVtbl->Release(oop);
                }
                ref->lpVtbl->Release(ref);
            }

            /* CreateFromUri with file:/// URI */
            HSTRING_ huri_cls = mk_hstr(L"Windows.Foundation.Uri");
            IUriFactory_t *uf = NULL;
            if (SUCCEEDED(pRoGetActivationFactory(huri_cls, &IID_IUriFactory_t, (void **)&uf)) && uf) {
                WCHAR uri_buf[MAX_PATH + 32];
                wcscpy(uri_buf, L"file:///");
                size_t base = wcslen(uri_buf);
                for (size_t i = 0; fpath[i] && base + i + 1 < MAX_PATH + 32; ++i)
                    uri_buf[base + i] = (fpath[i] == L'\\') ? L'/' : fpath[i];
                uri_buf[base + wcslen(fpath)] = 0;
                HSTRING_ hu = mk_hstr(uri_buf);
                IUnknown *uobj = NULL;
                if (SUCCEEDED(uf->lpVtbl->CreateUri(uf, hu, &uobj)) && uobj) {
                    IRasRef_t *uref = NULL;
                    hr = rrs->lpVtbl->CreateFromUri(rrs, uobj, (void **)&uref);
                    CHECK(SUCCEEDED(hr) && uref != NULL, "CreateFromUri hr=0x%lx", (unsigned long)hr);
                    if (uref) {
                        IAsyncOpPtr_t *oop = NULL;
                        hr = uref->lpVtbl->OpenReadAsync(uref, &oop);
                        CHECK(SUCCEEDED(hr) && oop != NULL, "CreateFromUri->OpenReadAsync");
                        if (oop) {
                            IUnknown *stm = NULL;
                            hr = oop->lpVtbl->GetResults(oop, (void **)&stm);
                            CHECK(SUCCEEDED(hr) && stm != NULL, "CreateFromUri OpenReadAsync GetResults hr=0x%lx", (unsigned long)hr);
                            if (stm) IUnknown_Release(stm);
                            oop->lpVtbl->Release(oop);
                        }
                        uref->lpVtbl->Release(uref);
                    }
                    IUnknown_Release(uobj);
                }
                pWindowsDeleteString(hu);
                uf->lpVtbl->Release(uf);
            }
            pWindowsDeleteString(huri_cls);
            rrs->lpVtbl->Release(rrs);
        }

        /* StorageItemAccessList: Add + get_Entries + GetItemAsync + GetFileAsync + GetFolderAsync mismatch */
        IAccessList_t *al = NULL;
        hr = pGetAccessList(&IID_IAccessList_t, (void **)&al);
        CHECK(SUCCEEDED(hr) && al != NULL, "GetSystemPersistedStorageItemList hr=0x%lx", (unsigned long)hr);
        if (al) {
            HSTRING_ hmeta = mk_hstr(L"meta_tag");
            HSTRING_ tok = NULL;
            hr = al->lpVtbl->Add(al, item, hmeta, &tok);
            CHECK(SUCCEEDED(hr) && tok != NULL, "AccessList::Add hr=0x%lx", (unsigned long)hr);
            if (tok) {
                IVecViewALE_t *entries = NULL;
                hr = al->lpVtbl->get_Entries(al, &entries);
                CHECK(SUCCEEDED(hr) && entries != NULL, "AccessList::get_Entries hr=0x%lx", (unsigned long)hr);
                if (entries) {
                    UINT32 sz = 0;
                    CHECK(SUCCEEDED(entries->lpVtbl->get_Size(entries, &sz)) && sz == 1, "Entries size=%u", sz);
                    ALE_t e = { NULL, NULL };
                    hr = entries->lpVtbl->GetAt(entries, 0, &e);
                    CHECK(SUCCEEDED(hr) && e.Token && hstr_eq(e.Metadata, L"meta_tag"), "Entries[0] metadata matches");
                    if (e.Token) pWindowsDeleteString(e.Token);
                    if (e.Metadata) pWindowsDeleteString(e.Metadata);
                    entries->lpVtbl->Release(entries);
                }
                IAsyncOpPtr_t *gop = NULL;
                hr = al->lpVtbl->GetFileAsync(al, tok, &gop);
                CHECK(SUCCEEDED(hr) && gop != NULL, "AccessList::GetFileAsync hr=0x%lx", (unsigned long)hr);
                if (gop) {
                    IStorageFile_t *gotf = NULL;
                    hr = gop->lpVtbl->GetResults(gop, (void **)&gotf);
                    CHECK(SUCCEEDED(hr) && gotf != NULL, "AccessList::GetFileAsync GetResults");
                    if (gotf) {
                        /* Verify real IStorageFile vtable directly! */
                        HSTRING_ ft = NULL;
                        CHECK(SUCCEEDED(gotf->lpVtbl->get_FileType(gotf, &ft)) && hstr_eq(ft, L".txt"), "GetFileAsync IStorageFile::get_FileType");
                        if (ft) pWindowsDeleteString(ft);
                        /* Verify OpenTransactedWriteAsync returns IStorageStreamTransaction */
                        IAsyncOpPtr_t *txop = NULL;
                        CHECK(SUCCEEDED(gotf->lpVtbl->OpenTransactedWriteAsync(gotf, &txop)) && txop, "ws IStorageFile::OpenTransactedWriteAsync");
                        if (txop) {
                            IStorageStreamTx_t *tx = NULL;
                            CHECK(SUCCEEDED(txop->lpVtbl->GetResults(txop, (void **)&tx)) && tx, "ws OpenTransactedWriteAsync GetResults");
                            if (tx) {
                                IUnknown *st = NULL;
                                CHECK(SUCCEEDED(tx->lpVtbl->get_Stream(tx, &st)) && st, "ws Tx::get_Stream");
                                if (st) IUnknown_Release(st);
                                IAsyncAct_t *cact = NULL;
                                CHECK(SUCCEEDED(tx->lpVtbl->CommitAsync(tx, &cact)) && cact && SUCCEEDED(cact->lpVtbl->GetResults(cact)), "ws Tx::CommitAsync");
                                if (cact) cact->lpVtbl->Release(cact);
                                IClosable_t *cl = NULL;
                                if (SUCCEEDED(tx->lpVtbl->QueryInterface(tx, &IID_IClosable_t, (void **)&cl)) && cl) {
                                    CHECK(SUCCEEDED(cl->lpVtbl->Close(cl)), "ws Tx::Close");
                                    cl->lpVtbl->Release(cl);
                                    st = NULL;
                                    CHECK(tx->lpVtbl->get_Stream(tx, &st) == (HRESULT)0x80000013 && st == NULL, "ws Tx::get_Stream after Close == RO_E_CLOSED");
                                }
                                tx->lpVtbl->Release(tx);
                            }
                            txop->lpVtbl->Release(txop);
                        }
                        /* Also QI IStorageItem from IStorageFile */
                        IStorageItem_t *gotsi = NULL;
                        CHECK(SUCCEEDED(gotf->lpVtbl->QueryInterface(gotf, &IID_IStorageItem_t, (void **)&gotsi)) && gotsi, "GetFileAsync QI IStorageItem");
                        if (gotsi) {
                            HSTRING_ gn = NULL;
                            CHECK(SUCCEEDED(gotsi->lpVtbl->get_Name(gotsi, &gn)) && hstr_eq(gn, L"sample.txt"), "GetFileAsync IStorageItem::get_Name");
                            if (gn) pWindowsDeleteString(gn);
                            gotsi->lpVtbl->Release(gotsi);
                        }
                        gotf->lpVtbl->Release(gotf);
                    }
                    gop->lpVtbl->Release(gop);
                }
                /* Verify GetItemAsync returns real IStorageItem directly */
                hr = al->lpVtbl->GetItemAsync(al, tok, &gop);
                CHECK(SUCCEEDED(hr) && gop != NULL, "AccessList::GetItemAsync");
                if (gop) {
                    IStorageItem_t *goti = NULL;
                    if (SUCCEEDED(gop->lpVtbl->GetResults(gop, (void **)&goti)) && goti) {
                        HSTRING_ gn = NULL;
                        CHECK(SUCCEEDED(goti->lpVtbl->get_Name(goti, &gn)) && hstr_eq(gn, L"sample.txt"), "AccessList::GetItemAsync IStorageItem::get_Name");
                        if (gn) pWindowsDeleteString(gn);
                        goti->lpVtbl->Release(goti);
                    }
                    gop->lpVtbl->Release(gop);
                }
                /* Mismatch: requesting folder for a file token fails in GetResults */
                IAsyncOpPtr_t *fop = NULL;
                hr = al->lpVtbl->GetFolderAsync(al, tok, &fop);
                CHECK(SUCCEEDED(hr) && fop != NULL, "AccessList::GetFolderAsync(file)");
                if (fop) {
                    IUnknown *bad = NULL;
                    CHECK(FAILED(fop->lpVtbl->GetResults(fop, (void **)&bad)), "GetFolderAsync on file fails");
                    fop->lpVtbl->Release(fop);
                }
                pWindowsDeleteString(tok);
            }
            /* Verify trailing-slash directory StorageItemObj + AccessList::GetFolderAsync returns real IStorageFolder */
            WCHAR dir_slash[MAX_PATH + 4];
            _snwprintf(dir_slash, MAX_PATH + 4, L"%s\\", dir);
            IStorageItem_t *dir_si = NULL;
            if (SUCCEEDED(pCreateFromPath(dir_slash, 0, &IID_IStorageItem_t, (void **)&dir_si)) && dir_si) {
                HSTRING_ dn = NULL;
                CHECK(SUCCEEDED(dir_si->lpVtbl->get_Name(dir_si, &dn)) && dn != NULL && !hstr_eq(dn, L""), "StorageItemObj trailing slash name non-empty");
                if (dn) pWindowsDeleteString(dn);
                HSTRING_ dtok = NULL;
                if (SUCCEEDED(al->lpVtbl->AddDefault(al, dir_si, &dtok)) && dtok) {
                    IAsyncOpPtr_t *dfop = NULL;
                    if (SUCCEEDED(al->lpVtbl->GetFolderAsync(al, dtok, &dfop)) && dfop) {
                        IUnknown *dfol = NULL;
                        CHECK(SUCCEEDED(dfop->lpVtbl->GetResults(dfop, (void **)&dfol)) && dfol, "AccessList::GetFolderAsync(dir) GetResults");
                        if (dfol) {
                            typedef struct { void *u[6]; void *m[9]; HRESULT (WINAPI *GetItemsAsync)(void *, IAsyncOpPtr_t **); } WsFolderV;
                            IAsyncOpPtr_t *iop = NULL;
                            CHECK(SUCCEEDED(((const WsFolderV *)(*(void **)dfol))->GetItemsAsync(dfol, &iop)) && iop, "AccessList GetFolderAsync real IStorageFolder::GetItemsAsync");
                            if (iop) iop->lpVtbl->Release(iop);
                            IUnknown_Release(dfol);
                        }
                        dfop->lpVtbl->Release(dfop);
                    }
                    pWindowsDeleteString(dtok);
                }
                dir_si->lpVtbl->Release(dir_si);
            }
            pWindowsDeleteString(hmeta);
            al->lpVtbl->Release(al);
        }

        /* StorageItemObj::RenameAsync + DeleteAsync */
        HSTRING_ hbad = mk_hstr(L"bad\\name.txt");
        IAsyncAct_t *ract = NULL;
        CHECK(item->lpVtbl->RenameAsyncDefault(item, hbad, &ract) == E_INVALIDARG, "RenameAsync rejects path sep");
        pWindowsDeleteString(hbad);

        HSTRING_ hnew = mk_hstr(L"renamed.txt");
        hr = item->lpVtbl->RenameAsyncDefault(item, hnew, &ract);
        pWindowsDeleteString(hnew);
        CHECK(SUCCEEDED(hr) && ract != NULL && SUCCEEDED(ract->lpVtbl->GetResults(ract)), "RenameAsync succeeded");
        if (ract) ract->lpVtbl->Release(ract);
        HSTRING_ cur_name = NULL;
        CHECK(SUCCEEDED(item->lpVtbl->get_Name(item, &cur_name)) && hstr_eq(cur_name, L"renamed.txt"), "Name updated after RenameAsync");
        if (cur_name) pWindowsDeleteString(cur_name);
        CHECK(GetFileAttributesW(fpath2) != INVALID_FILE_ATTRIBUTES, "renamed file exists on disk");

        IAsyncAct_t *dact = NULL;
        hr = item->lpVtbl->DeleteAsyncDefault(item, &dact);
        CHECK(SUCCEEDED(hr) && dact != NULL && SUCCEEDED(dact->lpVtbl->GetResults(dact)), "DeleteAsync succeeded");
        if (dact) dact->lpVtbl->Release(dact);
        CHECK(GetFileAttributesW(fpath2) == INVALID_FILE_ATTRIBUTES, "deleted file removed from disk");

        item->lpVtbl->Release(item);
    }

    /* EmptyShellItemArrayObj::GetPropertyDescriptionList */
    ISIA_t *sia = NULL;
    hr = pCreateSIA(NULL, &IID_IShellItemArray_t, (void **)&sia);
    CHECK(SUCCEEDED(hr) && sia != NULL, "CShellItemArray_CreateInstance hr=0x%lx", (unsigned long)hr);
    if (sia) {
        IPDL_t *pdl = NULL;
        hr = sia->lpVtbl->GetPropertyDescriptionList(sia, NULL, &IID_IPropDescList_t, (void **)&pdl);
        CHECK(SUCCEEDED(hr) && pdl != NULL, "EmptyShellItemArray::GetPropertyDescriptionList hr=0x%lx", (unsigned long)hr);
        if (pdl) {
            UINT cnt = 99;
            CHECK(SUCCEEDED(pdl->lpVtbl->GetCount(pdl, &cnt)) && cnt == 0, "PropDescList GetCount==0 got %u", cnt);
            pdl->lpVtbl->Release(pdl);
        }
        sia->lpVtbl->Release(sia);
    }

    RemoveDirectoryW(dir);
}

/* ============================================================================
 * 3. winrt_classes_ext: BufferStatics, DisplayInfo, KeyCredential, CoreText,
 *    PackageManager/StorageFolder, AppCapability, MediaTranscoder,
 *    DisplayUpdater, SpeechRecognizer, OnlineId, Unified XML DOM + Toast
 * ============================================================================ */
static const GUID IID_IBufferFactory_t   = { 0x71af914d, 0xc10f, 0x484b, { 0xbc,0x50,0x14,0xbc,0x62,0x3b,0x3a,0x27 } };
static const GUID IID_IBufferStatics_t   = { 0xe901e65b, 0xd716, 0x475a, { 0xa9,0x0a,0xaf,0x72,0x29,0xb1,0xe7,0x41 } };
static const GUID IID_IBufferByteAccess_t= { 0x905a0fef, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID IID_IMemBuf_t          = { 0xfbc4dd2a, 0x245b, 0x11e4, { 0xaf,0x98,0x68,0x94,0x23,0x26,0x0c,0xf8 } };
static const GUID IID_IMemBufByteAccess_t= { 0x5b0d3235, 0x4dba, 0x4d44, { 0x86,0x5e,0x8f,0x1d,0x0e,0x4f,0xd0,0x4d } };
static const GUID IID_IDispInfoStatics_t = { 0xc6a02a6c, 0xd452, 0x44dc, { 0xba,0x07,0x96,0xf3,0xc6,0xad,0xf9,0xd1 } };
static const GUID IID_IKeyCredStatics_t  = { 0x6aac468b, 0x0ef1, 0x4ce0, { 0x82,0x90,0x41,0x06,0xda,0x6a,0x63,0xb5 } };
static const GUID IID_IKeyCredResult_t   = { 0x58cd7703, 0x8d87, 0x4249, { 0x9b,0x58,0xf6,0x59,0x8c,0xc9,0x64,0x4e } };
static const GUID IID_ICoreTextStatics_t = { 0x1520a388, 0xe2cf, 0x4d65, { 0xae,0xb9,0xb3,0x2d,0x86,0xfe,0x39,0xb9 } };
static const GUID IID_ICoreTextEditCtx_t = { 0xbf6608af, 0x4041, 0x47c3, { 0xb2,0x63,0xa9,0x18,0xeb,0x5e,0xae,0xf2 } };
static const GUID IID_IPkgMgr_t          = { 0x9a7d4b65, 0x5e8f, 0x4fc7, { 0xa2,0xe5,0x7f,0x69,0x25,0xcb,0x8b,0x53 } };
static const GUID IID_IPkgMgr2_t         = { 0xf7aad08d, 0x0840, 0x46f2, { 0xb5,0xd8,0xca,0xd4,0x76,0x93,0xa0,0x95 } };
static const GUID IID_IPkg3_t            = { 0x5f738b61, 0xf86a, 0x4917, { 0x93,0xd1,0xf1,0xee,0x9d,0x3b,0x35,0xd9 } };
static const GUID IID_IPkgStatus_t       = { 0x5fe74f71, 0xa365, 0x4c09, { 0xa0,0x2d,0x04,0x6d,0x52,0x5e,0xa1,0xda } };
static const GUID IID_IAppDisplayInfo_t  = { 0x1aeb1103, 0xe4d4, 0x41aa, { 0xa4,0xf6,0xc4,0xa2,0x76,0xe7,0x9e,0xac } };
static const GUID IID_IAppCapStatics_t   = { 0x7c353e2a, 0x46ee, 0x44e5, { 0xaf,0x3d,0x6a,0xd3,0xfc,0x49,0xbd,0x22 } };
static const GUID IID_IMapView_AppCap_t  = { 0x20366438, 0x9fab, 0x5c12, { 0x87,0xeb,0xda,0x86,0x7e,0x38,0x3f,0xe7 } };
static const GUID IID_ISMTCStatics_t     = { 0x43ba380a, 0xeca4, 0x4832, { 0x91,0xab,0xd4,0x15,0xfa,0xe4,0x84,0xc6 } };
static const GUID IID_ISMTCUpdater_t     = { 0x8abbc53e, 0xfa55, 0x4ecf, { 0xad,0x8e,0xc9,0x84,0xe5,0xdd,0x15,0x50 } };
static const GUID IID_IVideoDispProps_t  = { 0x5609fdb1, 0x5d2d, 0x4872, { 0x81,0x70,0x45,0xde,0xe5,0xbc,0x2f,0x5c } };
static const GUID IID_IImageDispProps_t  = { 0xcd0bc7ef, 0x54e7, 0x411f, { 0x99,0x33,0xf0,0xe9,0x8b,0x0a,0x96,0xd2 } };
static const GUID IID_ISpeechRec_t       = { 0x0bc3c9cb, 0xc26a, 0x40f2, { 0xae,0xb5,0x80,0x96,0xb2,0xe4,0x80,0x73 } };
static const GUID IID_ISpeechTimeouts_t  = { 0x2ef76fca, 0x6a3c, 0x4dca, { 0xa1,0x53,0xdf,0x1b,0xc8,0x8a,0x79,0xaf } };
static const GUID IID_ISpeechUIOpts_t    = { 0x7888d641, 0xb92b, 0x44ba, { 0xa2,0x5f,0xd1,0x86,0x46,0x30,0x64,0x1f } };
static const GUID IID_ISpeechResult_t    = { 0x4e303157, 0x034e, 0x4652, { 0x85,0x7e,0xd0,0x45,0x4c,0xc4,0xbe,0xec } };
static const GUID IID_IMediaTranscoder_t = { 0x190c99d2, 0xa0aa, 0x4d34, { 0x86,0xbc,0xee,0xd1,0xb1,0x2c,0x2f,0x5b } };
static const GUID IID_IPrepTransRes_t    = { 0x05f25dce, 0x994f, 0x4a34, { 0x9d,0x68,0x97,0xcc,0xce,0x17,0x30,0xd6 } };
static const GUID IID_IOnlineIdStatics_t = { 0x85047792, 0xf634, 0x41e3, { 0x96,0xa4,0x51,0x64,0xe9,0x02,0xc7,0x40 } };
static const GUID IID_IOnlineIdForUser_t = { 0x5798befb, 0x1de4, 0x4186, { 0xa2,0xe6,0xb5,0x63,0xf8,0x6a,0xaf,0x44 } };
static const GUID IID_IOnlineIdTicket_t  = { 0xdb0a5ff8, 0xb098, 0x4acd, { 0x9d,0x13,0x9e,0x64,0x06,0x52,0xb5,0xb6 } };
static const GUID IID_IToastMgrStatics_t = { 0x50ac103f, 0xd235, 0x4598, { 0xbb,0xef,0x98,0xfe,0x4d,0x1a,0x3a,0xd4 } };
static const GUID IID_IXmlDocument_t     = { 0xf7f3a506, 0x1e87, 0x42d6, { 0xbc,0xfb,0xb8,0xc8,0x09,0xfa,0x54,0x94 } };
static const GUID IID_IXmlDocumentIO_t   = { 0x6cd0e74e, 0xee65, 0x4489, { 0x9e,0xbf,0xca,0x43,0xe8,0x7b,0xa6,0x37 } };
static const GUID IID_IXmlNode_t         = { 0x1c741d59, 0x2122, 0x47d5, { 0xa8,0x56,0x83,0xf3,0xd4,0x21,0x48,0x75 } };
static const GUID IID_IXmlNodeSer_t      = { 0x5cc5b382, 0xe6dd, 0x4991, { 0xab,0xef,0x06,0xd8,0xd2,0xe7,0xbd,0x0c } };
static const GUID IID_IXmlElement_t      = { 0x2dfb8a1f, 0x6b10, 0x4ef8, { 0x9f,0x83,0xef,0xcc,0xe8,0xfa,0xec,0x37 } };
static const GUID IID_IXmlNodeList_t     = { 0x8c60ad77, 0x83a4, 0x4ec1, { 0x9c,0x54,0x7b,0xa4,0x29,0xe1,0x3d,0xa6 } };
static const GUID IID_IXmlNamedNodeMap_t = { 0xb3a69eb0, 0xaab0, 0x4b82, { 0xa6,0xfa,0xb1,0x45,0x3f,0x7c,0x02,0x1b } };
static const GUID IID_IXmlAttribute_t    = { 0xac144aa4, 0xb4f1, 0x4db6, { 0xb2,0x06,0x8a,0x22,0xc3,0x08,0xdb,0x0a } };
static const GUID IID_IXmlCharData_t     = { 0x132e42ab, 0x4e36, 0x4df6, { 0xb1,0xc8,0x0c,0xe6,0x2f,0xd8,0x8b,0x26 } };
static const GUID IID_IXmlText_t         = { 0xf931a4cb, 0x308d, 0x4760, { 0xa1,0xd5,0x43,0xb6,0x74,0x50,0xac,0x7e } };
static const GUID IID_IXmlPI_t           = { 0x2707fd1e, 0x1e92, 0x4ece, { 0xb6,0xf4,0x26,0xf0,0x69,0x07,0x8d,0xdc } };
static const GUID IID_IXmlDomImpl_t      = { 0x6de58132, 0xf11d, 0x4fbb, { 0x8c,0xc6,0x58,0x3c,0xba,0x93,0x11,0x2f } };
static const GUID IID_IPropValStatics_t  = { 0x629bdbc8, 0xd932, 0x4ff4, { 0x96,0xb9,0x8d,0x96,0xc5,0xc1,0xe8,0x58 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    void *pad[3];
    HRESULT (WINAPI *Create)(void *, UINT32, void **);
} IBufFactVtbl;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    void *pad[3];
    HRESULT (WINAPI *CreateCopyFromMemoryBuffer)(void *, IUnknown *, void **);
    HRESULT (WINAPI *CreateMemoryBufferOverIBuffer)(void *, IUnknown *, void **);
} IBufStatVtbl;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    void *pad[3];
    HRESULT (WINAPI *get_Capacity)(void *, UINT32 *);
    HRESULT (WINAPI *get_Length)(void *, UINT32 *);
    HRESULT (WINAPI *put_Length)(void *, UINT32);
} IBufVtbl;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Buffer)(void *, BYTE **);
} IBufBAVtbl;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    void *pad[3];
    HRESULT (WINAPI *CreateReference)(void *, void **);
} IMemBufVtbl;
typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetBuffer)(void *, BYTE **, UINT32 *);
} IMemBufBAVtbl;

#define VT(obj, T) ((const T *)(*(void **)(obj)))

static void test_buffer_memorybuffer(void)
{
    HSTRING_ cls = mk_hstr(L"Windows.Storage.Streams.Buffer");
    void *bf = NULL, *bs = NULL;
    CHECK(SUCCEEDED(pRoGetActivationFactory(cls, &IID_IBufferFactory_t, &bf)) && bf, "BufferFactory");
    CHECK(SUCCEEDED(pRoGetActivationFactory(cls, &IID_IBufferStatics_t, &bs)) && bs, "BufferStatics");
    pWindowsDeleteString(cls);
    if (!bf || !bs) return;

    void *buf = NULL;
    CHECK(SUCCEEDED(VT(bf, IBufFactVtbl)->Create(bf, 16, &buf)) && buf, "Buffer::Create(16)");
    CHECK(SUCCEEDED(VT(buf, IBufVtbl)->put_Length(buf, 8)), "Buffer::put_Length(8)");
    void *ba = NULL;
    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)buf, &IID_IBufferByteAccess_t, &ba)) && ba, "QI IBufferByteAccess");
    BYTE *bptr = NULL;
    CHECK(SUCCEEDED(VT(ba, IBufBAVtbl)->Buffer(ba, &bptr)) && bptr, "IBufferByteAccess::Buffer");
    memcpy(bptr, "ABCDEFGH", 8);

    /* CreateMemoryBufferOverIBuffer -> live zero-copy view */
    void *mb = NULL;
    CHECK(VT(bs, IBufStatVtbl)->CreateMemoryBufferOverIBuffer(bs, NULL, &mb) == E_INVALIDARG, "CreateMemoryBufferOverIBuffer(NULL)");
    CHECK(SUCCEEDED(VT(bs, IBufStatVtbl)->CreateMemoryBufferOverIBuffer(bs, (IUnknown *)buf, &mb)) && mb, "CreateMemoryBufferOverIBuffer");
    if (mb) {
        void *mbi = NULL;
        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)mb, &IID_IMemBuf_t, &mbi)) && mbi, "QI IMemoryBuffer");
        if (mbi) {
            void *ref = NULL;
            CHECK(SUCCEEDED(VT(mbi, IMemBufVtbl)->CreateReference(mbi, &ref)) && ref, "CreateReference");
            if (ref) {
                void *mba = NULL;
                CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ref, &IID_IMemBufByteAccess_t, &mba)) && mba, "QI IMemoryBufferByteAccess");
                if (mba) {
                    BYTE *mptr = NULL; UINT32 mcap = 0;
                    CHECK(SUCCEEDED(VT(mba, IMemBufBAVtbl)->GetBuffer(mba, &mptr, &mcap)) && mptr && mcap == 8, "GetBuffer cap=%u", mcap);
                    CHECK(memcmp(mptr, "ABCDEFGH", 8) == 0, "MemoryBuffer sees IBuffer bytes");
                    mptr[0] = 'Z';
                    CHECK(bptr[0] == 'Z', "Zero-copy mutation reflected in IBuffer");
                    IUnknown_Release((IUnknown *)mba);
                }
                IUnknown_Release((IUnknown *)ref);
            }
            IUnknown_Release((IUnknown *)mbi);
        }

        /* CreateCopyFromMemoryBuffer -> independent copy */
        void *copy = NULL;
        CHECK(VT(bs, IBufStatVtbl)->CreateCopyFromMemoryBuffer(bs, NULL, &copy) == E_INVALIDARG, "CreateCopyFromMemoryBuffer(NULL)");
        CHECK(SUCCEEDED(VT(bs, IBufStatVtbl)->CreateCopyFromMemoryBuffer(bs, (IUnknown *)mb, &copy)) && copy, "CreateCopyFromMemoryBuffer");
        if (copy) {
            UINT32 len = 0;
            CHECK(SUCCEEDED(VT(copy, IBufVtbl)->get_Length(copy, &len)) && len == 8, "Copied buffer length=%u", len);
            void *cba = NULL; BYTE *cptr = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)copy, &IID_IBufferByteAccess_t, &cba)) && cba) {
                CHECK(SUCCEEDED(VT(cba, IBufBAVtbl)->Buffer(cba, &cptr)) && cptr && memcmp(cptr, "ZBCDEFGH", 8) == 0, "Copied buffer bytes match");
                bptr[0] = 'Q';
                CHECK(cptr[0] == 'Z', "Copied buffer is independent");
                IUnknown_Release((IUnknown *)cba);
            }
            IUnknown_Release((IUnknown *)copy);
        }
        IUnknown_Release((IUnknown *)mb);
    }

    IUnknown_Release((IUnknown *)ba);
    IUnknown_Release((IUnknown *)buf);
    IUnknown_Release((IUnknown *)bs);
    IUnknown_Release((IUnknown *)bf);
}

static void test_display_keycred_coretext_transcoder_onlineid(void)
{
    /* DisplayInformation::GetColorProfileAsync */
    {
        typedef struct { void *u[6]; HRESULT (WINAPI *GetForCurrentView)(void *, void **); } StatV;
        typedef struct {
            void *u[6];
            void *m[13]; /* slots 6..18 */
            HRESULT (WINAPI *GetColorProfileAsync)(void *, IAsyncOpPtr_t **);
        } DispV;
        HSTRING_ c = mk_hstr(L"Windows.Graphics.Display.DisplayInformation");
        void *st = NULL, *di = NULL;
        CHECK(SUCCEEDED(pRoGetActivationFactory(c, &IID_IDispInfoStatics_t, &st)) && st, "DisplayInfo statics");
        pWindowsDeleteString(c);
        if (st) {
            CHECK(SUCCEEDED(VT(st, StatV)->GetForCurrentView(st, &di)) && di, "DisplayInfo::GetForCurrentView");
            if (di) {
                IAsyncOpPtr_t *op = NULL;
                HRESULT hr = VT(di, DispV)->GetColorProfileAsync(di, &op);
                CHECK(SUCCEEDED(hr) && op != NULL, "GetColorProfileAsync hr=0x%lx", (unsigned long)hr);
                if (op) {
                    void *stm = (void *)(uintptr_t)0xdead;
                    CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &stm)) && stm == NULL, "GetColorProfileAsync result==NULL");
                    op->lpVtbl->Release(op);
                }
                IUnknown_Release((IUnknown *)di);
            }
            IUnknown_Release((IUnknown *)st);
        }
    }

    /* KeyCredentialManager::RequestCreateAsync & OpenAsync */
    {
        typedef struct {
            void *u[6];
            void *IsSupportedAsync;
            void *RenewAttestationAsync;
            HRESULT (WINAPI *RequestCreateAsync)(void *, HSTRING_, INT32, IAsyncOpPtr_t **);
            HRESULT (WINAPI *OpenAsync)(void *, HSTRING_, IAsyncOpPtr_t **);
        } KCV;
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *get_Credential)(void *, void **);
            HRESULT (WINAPI *get_Status)(void *, INT32 *);
        } KCRV;
        HSTRING_ c = mk_hstr(L"Windows.Security.Credentials.KeyCredentialManager");
        void *st = NULL;
        CHECK(SUCCEEDED(pRoGetActivationFactory(c, &IID_IKeyCredStatics_t, &st)) && st, "KeyCred statics");
        pWindowsDeleteString(c);
        if (st) {
            IAsyncOpPtr_t *op = NULL;
            CHECK(VT(st, KCV)->OpenAsync(st, NULL, &op) == E_INVALIDARG, "KeyCred::OpenAsync(NULL)");
            HSTRING_ nm = mk_hstr(L"test_key");
            CHECK(SUCCEEDED(VT(st, KCV)->OpenAsync(st, nm, &op)) && op, "KeyCred::OpenAsync");
            if (op) {
                void *res = NULL;
                CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &res)) && res, "OpenAsync GetResults");
                if (res) {
                    void *kr = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res, &IID_IKeyCredResult_t, &kr)) && kr) {
                        INT32 status = -1; void *cred = (void *)(uintptr_t)1;
                        CHECK(SUCCEEDED(VT(kr, KCRV)->get_Status(kr, &status)) && status == 2, "OpenAsync Status==NotFound(2)");
                        CHECK(SUCCEEDED(VT(kr, KCRV)->get_Credential(kr, &cred)) && cred == NULL, "OpenAsync Credential==NULL");
                        IUnknown_Release((IUnknown *)kr);
                    }
                    IUnknown_Release((IUnknown *)res);
                }
                op->lpVtbl->Release(op);
            }
            CHECK(SUCCEEDED(VT(st, KCV)->RequestCreateAsync(st, nm, 0, &op)) && op, "KeyCred::RequestCreateAsync");
            if (op) { op->lpVtbl->Release(op); }
            pWindowsDeleteString(nm);
            IUnknown_Release((IUnknown *)st);
        }
    }

    /* CoreTextServicesManager::CreateEditContext */
    {
        typedef struct { void *u[6]; HRESULT (WINAPI *GetForCurrentView)(void *, void **); } CTSV;
        typedef struct { void *u[6]; void *m[3]; HRESULT (WINAPI *CreateEditContext)(void *, void **); } CTMV;
        typedef struct { INT32 a, b; } CTRange_t;
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *get_Name)(void *, HSTRING_ *);
            HRESULT (WINAPI *put_Name)(void *, HSTRING_);
            HRESULT (WINAPI *get_InputScope)(void *, INT32 *);
            HRESULT (WINAPI *put_InputScope)(void *, INT32);
            HRESULT (WINAPI *get_IsReadOnly)(void *, BYTE *);
            HRESULT (WINAPI *put_IsReadOnly)(void *, BYTE);
            HRESULT (WINAPI *get_InputPaneDisplayPolicy)(void *, INT32 *);
            HRESULT (WINAPI *put_InputPaneDisplayPolicy)(void *, INT32);
            void *ev[18];
            HRESULT (WINAPI *NotifyFocusEnter)(void *);
            HRESULT (WINAPI *NotifyFocusLeave)(void *);
            HRESULT (WINAPI *NotifyTextChanged)(void *, CTRange_t, INT32, CTRange_t);
            HRESULT (WINAPI *NotifySelectionChanged)(void *, CTRange_t);
            HRESULT (WINAPI *NotifyLayoutChanged)(void *);
        } CTECV;
        HSTRING_ c = mk_hstr(L"Windows.UI.Text.Core.CoreTextServicesManager");
        void *st = NULL, *mgr = NULL;
        CHECK(SUCCEEDED(pRoGetActivationFactory(c, &IID_ICoreTextStatics_t, &st)) && st, "CoreText statics");
        pWindowsDeleteString(c);
        if (st) {
            CHECK(SUCCEEDED(VT(st, CTSV)->GetForCurrentView(st, &mgr)) && mgr, "CoreText::GetForCurrentView");
            if (mgr) {
                void *ctx = NULL;
                CHECK(SUCCEEDED(VT(mgr, CTMV)->CreateEditContext(mgr, &ctx)) && ctx, "CreateEditContext");
                if (ctx) {
                    void *ec = NULL;
                    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ctx, &IID_ICoreTextEditCtx_t, &ec)) && ec, "QI ICoreTextEditContext");
                    if (ec) {
                        HSTRING_ hn = mk_hstr(L"EditBox1"), got = NULL;
                        INT32 sc = 0, pol = 0; BYTE ro = 0;
                        CHECK(SUCCEEDED(VT(ec, CTECV)->put_Name(ec, hn)) && SUCCEEDED(VT(ec, CTECV)->get_Name(ec, &got)) && hstr_eq(got, L"EditBox1"), "EditContext Name");
                        CHECK(SUCCEEDED(VT(ec, CTECV)->put_InputScope(ec, 5)) && SUCCEEDED(VT(ec, CTECV)->get_InputScope(ec, &sc)) && sc == 5, "EditContext InputScope");
                        CHECK(SUCCEEDED(VT(ec, CTECV)->put_IsReadOnly(ec, 1)) && SUCCEEDED(VT(ec, CTECV)->get_IsReadOnly(ec, &ro)) && ro == 1, "EditContext IsReadOnly");
                        CHECK(VT(ec, CTECV)->put_InputPaneDisplayPolicy(ec, 99) == E_INVALIDARG, "EditContext invalid policy");
                        CHECK(SUCCEEDED(VT(ec, CTECV)->put_InputPaneDisplayPolicy(ec, 1)) && SUCCEEDED(VT(ec, CTECV)->get_InputPaneDisplayPolicy(ec, &pol)) && pol == 1, "EditContext policy");
                        CHECK(SUCCEEDED(VT(ec, CTECV)->NotifyFocusEnter(ec)), "NotifyFocusEnter");
                        CHECK(SUCCEEDED(VT(ec, CTECV)->NotifyLayoutChanged(ec)), "NotifyLayoutChanged");
                        CHECK(SUCCEEDED(VT(ec, CTECV)->NotifyFocusLeave(ec)), "NotifyFocusLeave");
                        if (got) pWindowsDeleteString(got);
                        pWindowsDeleteString(hn);
                        IUnknown_Release((IUnknown *)ec);
                    }
                    IUnknown_Release((IUnknown *)ctx);
                }
                IUnknown_Release((IUnknown *)mgr);
            }
            IUnknown_Release((IUnknown *)st);
        }
    }

    /* MediaTranscoder::PrepareFileTranscodeAsync & OnlineIdSystemAuthenticator::GetTicketAsync */
    {
        typedef struct {
            void *u[6]; void *m[13];
            HRESULT (WINAPI *PrepareFileTranscodeAsync)(void *, IUnknown *, IUnknown *, IUnknown *, IAsyncOpPtr_t **);
        } MTV;
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *get_CanTranscode)(void *, BYTE *);
            HRESULT (WINAPI *get_FailureReason)(void *, INT32 *);
            HRESULT (WINAPI *TranscodeAsync)(void *, IAsyncAct_t **);
        } PTV;
        HSTRING_ c = mk_hstr(L"Windows.Media.Transcoding.MediaTranscoder");
        IUnknown *mt = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(c, &mt)) && mt, "Activate MediaTranscoder");
        pWindowsDeleteString(c);
        if (mt) {
            void *im = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(mt, &IID_IMediaTranscoder_t, &im)) && im) {
                IAsyncOpPtr_t *op = NULL;
                CHECK(VT(im, MTV)->PrepareFileTranscodeAsync(im, NULL, mt, mt, &op) == E_INVALIDARG, "PrepareFileTranscodeAsync(NULL)");
                CHECK(SUCCEEDED(VT(im, MTV)->PrepareFileTranscodeAsync(im, mt, mt, mt, &op)) && op, "PrepareFileTranscodeAsync");
                if (op) {
                    void *res = NULL;
                    CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &res)) && res, "PrepareFileTranscodeAsync GetResults");
                    if (res) {
                        void *pr = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res, &IID_IPrepTransRes_t, &pr)) && pr) {
                            BYTE can = 1; INT32 reason = 0;
                            CHECK(SUCCEEDED(VT(pr, PTV)->get_CanTranscode(pr, &can)) && can == 0, "CanTranscode==0");
                            CHECK(SUCCEEDED(VT(pr, PTV)->get_FailureReason(pr, &reason)) && reason == 2, "FailureReason==CodecNotFound(2)");
                            IUnknown_Release((IUnknown *)pr);
                        }
                        IUnknown_Release((IUnknown *)res);
                    }
                    op->lpVtbl->Release(op);
                }
                IUnknown_Release((IUnknown *)im);
            }
            IUnknown_Release(mt);
        }

        typedef struct { void *u[6]; HRESULT (WINAPI *get_Default)(void *, void **); } OSV;
        typedef struct { void *u[6]; HRESULT (WINAPI *GetTicketAsync)(void *, IUnknown *, IAsyncOpPtr_t **); } OFUV;
        typedef struct { void *u[6]; HRESULT (WINAPI *get_Identity)(void *, void **); HRESULT (WINAPI *get_Status)(void *, INT32 *); HRESULT (WINAPI *get_ExtendedError)(void *, HRESULT *); } OTRV;
        c = mk_hstr(L"Windows.Security.Authentication.OnlineId.OnlineIdSystemAuthenticator");
        void *ost = NULL;
        CHECK(SUCCEEDED(pRoGetActivationFactory(c, &IID_IOnlineIdStatics_t, &ost)) && ost, "OnlineId statics");
        pWindowsDeleteString(c);
        if (ost) {
            void *defu = NULL;
            if (SUCCEEDED(VT(ost, OSV)->get_Default(ost, &defu)) && defu) {
                void *fu = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)defu, &IID_IOnlineIdForUser_t, &fu)) && fu) {
                    IAsyncOpPtr_t *op = NULL;
                    CHECK(VT(fu, OFUV)->GetTicketAsync(fu, NULL, &op) == E_INVALIDARG, "GetTicketAsync(NULL)");
                    CHECK(SUCCEEDED(VT(fu, OFUV)->GetTicketAsync(fu, (IUnknown *)defu, &op)) && op, "GetTicketAsync");
                    if (op) {
                        void *res = NULL;
                        CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &res)) && res, "GetTicketAsync GetResults");
                        if (res) {
                            void *tr = NULL;
                            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res, &IID_IOnlineIdTicket_t, &tr)) && tr) {
                                INT32 st = 0; HRESULT err = S_OK;
                                CHECK(SUCCEEDED(VT(tr, OTRV)->get_Status(tr, &st)) && st == 1, "TicketResult Status==Error(1)");
                                CHECK(SUCCEEDED(VT(tr, OTRV)->get_ExtendedError(tr, &err)) && err == E_ACCESSDENIED, "TicketResult ExtendedError");
                                IUnknown_Release((IUnknown *)tr);
                            }
                            IUnknown_Release((IUnknown *)res);
                        }
                        op->lpVtbl->Release(op);
                    }
                    IUnknown_Release((IUnknown *)fu);
                }
                IUnknown_Release((IUnknown *)defu);
            }
            IUnknown_Release((IUnknown *)ost);
        }
    }
}

static void test_media_speech_appcap(void)
{
    /* SystemMediaTransportControlsDisplayUpdater::get_VideoProperties & get_ImageProperties + ClearAll */
    {
        typedef struct { void *u[6]; HRESULT (WINAPI *GetForCurrentView)(void *, void **); } SSV;
        typedef struct { void *u[6]; void *m[2]; HRESULT (WINAPI *get_DisplayUpdater)(void *, void **); } SMV;
        typedef struct {
            void *u[6]; void *m[7];
            HRESULT (WINAPI *get_VideoProperties)(void *, void **);
            HRESULT (WINAPI *get_ImageProperties)(void *, void **);
            void *CopyFromFileAsync;
            HRESULT (WINAPI *ClearAll)(void *);
        } UPV;
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *get_Title)(void *, HSTRING_ *);
            HRESULT (WINAPI *put_Title)(void *, HSTRING_);
            HRESULT (WINAPI *get_Subtitle)(void *, HSTRING_ *);
            HRESULT (WINAPI *put_Subtitle)(void *, HSTRING_);
        } DPV;
        HSTRING_ c = mk_hstr(L"Windows.Media.SystemMediaTransportControls");
        void *st = NULL, *ctl = NULL;
        CHECK(SUCCEEDED(pRoGetActivationFactory(c, &IID_ISMTCStatics_t, &st)) && st, "SMTC statics");
        pWindowsDeleteString(c);
        if (st) {
            if (SUCCEEDED(VT(st, SSV)->GetForCurrentView(st, &ctl)) && ctl) {
                void *up0 = NULL, *up = NULL;
                if (SUCCEEDED(VT(ctl, SMV)->get_DisplayUpdater(ctl, &up0)) && up0) {
                    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)up0, &IID_ISMTCUpdater_t, &up)) && up) {
                        void *vp = NULL, *ip = NULL;
                        CHECK(SUCCEEDED(VT(up, UPV)->get_VideoProperties(up, &vp)) && vp, "get_VideoProperties");
                        CHECK(SUCCEEDED(VT(up, UPV)->get_ImageProperties(up, &ip)) && ip, "get_ImageProperties");
                        if (vp && ip) {
                            void *vpi = NULL, *ipi = NULL;
                            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)vp, &IID_IVideoDispProps_t, &vpi)) && vpi, "QI IVideoDisplayProperties");
                            CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ip, &IID_IImageDispProps_t, &ipi)) && ipi, "QI IImageDisplayProperties");
                            HSTRING_ ht = mk_hstr(L"Movie"), hs = mk_hstr(L"Sub"), g1 = NULL, g2 = NULL;
                            CHECK(SUCCEEDED(VT(vpi, DPV)->put_Title(vpi, ht)) && SUCCEEDED(VT(vpi, DPV)->get_Title(vpi, &g1)) && hstr_eq(g1, L"Movie"), "Video Title");
                            CHECK(SUCCEEDED(VT(ipi, DPV)->put_Subtitle(ipi, hs)) && SUCCEEDED(VT(ipi, DPV)->get_Subtitle(ipi, &g2)) && hstr_eq(g2, L"Sub"), "Image Subtitle");
                            if (g1) pWindowsDeleteString(g1);
                            if (g2) pWindowsDeleteString(g2);
                            CHECK(SUCCEEDED(VT(up, UPV)->ClearAll(up)), "ClearAll");
                            g1 = NULL; g2 = NULL;
                            CHECK(SUCCEEDED(VT(vpi, DPV)->get_Title(vpi, &g1)) && hstr_eq(g1, L""), "Video Title cleared");
                            CHECK(SUCCEEDED(VT(ipi, DPV)->get_Subtitle(ipi, &g2)) && hstr_eq(g2, L""), "Image Subtitle cleared");
                            if (g1) pWindowsDeleteString(g1);
                            if (g2) pWindowsDeleteString(g2);
                            pWindowsDeleteString(ht); pWindowsDeleteString(hs);
                            IUnknown_Release((IUnknown *)vpi); IUnknown_Release((IUnknown *)ipi);
                        }
                        if (vp) IUnknown_Release((IUnknown *)vp);
                        if (ip) IUnknown_Release((IUnknown *)ip);
                        IUnknown_Release((IUnknown *)up);
                    }
                    IUnknown_Release((IUnknown *)up0);
                }
                IUnknown_Release((IUnknown *)ctl);
            }
            IUnknown_Release((IUnknown *)st);
        }
    }

    /* SpeechRecognizer: Constraints->GetView, get_Timeouts, get_UIOptions, RecognizeAsync */
    {
        typedef struct {
            void *u[6];
            void *get_CurrentLanguage;
            HRESULT (WINAPI *get_Constraints)(void *, void **);
            HRESULT (WINAPI *get_Timeouts)(void *, void **);
            HRESULT (WINAPI *get_UIOptions)(void *, void **);
            void *CompileConstraintsAsync;
            HRESULT (WINAPI *RecognizeAsync)(void *, IAsyncOpPtr_t **);
            HRESULT (WINAPI *RecognizeWithUIAsync)(void *, IAsyncOpPtr_t **);
        } SRV;
        typedef struct {
            void *u[6]; void *GetAt; HRESULT (WINAPI *get_Size)(void *, UINT32 *);
            HRESULT (WINAPI *GetView)(void *, void **);
        } VecV;
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *get_Initial)(void *, INT64 *); HRESULT (WINAPI *put_Initial)(void *, INT64);
            HRESULT (WINAPI *get_End)(void *, INT64 *);     HRESULT (WINAPI *put_End)(void *, INT64);
            HRESULT (WINAPI *get_Babble)(void *, INT64 *);  HRESULT (WINAPI *put_Babble)(void *, INT64);
        } TMV;
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *get_Ex)(void *, HSTRING_ *); HRESULT (WINAPI *put_Ex)(void *, HSTRING_);
            HRESULT (WINAPI *get_Pr)(void *, HSTRING_ *); HRESULT (WINAPI *put_Pr)(void *, HSTRING_);
            HRESULT (WINAPI *get_RB)(void *, BYTE *);     HRESULT (WINAPI *put_RB)(void *, BYTE);
            HRESULT (WINAPI *get_Cf)(void *, BYTE *);     HRESULT (WINAPI *put_Cf)(void *, BYTE);
        } UIV;
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *get_Status)(void *, INT32 *);
            HRESULT (WINAPI *get_Text)(void *, HSTRING_ *);
            HRESULT (WINAPI *get_Confidence)(void *, INT32 *);
            HRESULT (WINAPI *get_SemanticInterpretation)(void *, void **);
            HRESULT (WINAPI *GetAlternates)(void *, UINT32, void **);
        } RESV;
        HSTRING_ c = mk_hstr(L"Windows.Media.SpeechRecognition.SpeechRecognizer");
        IUnknown *sr0 = NULL;
        CHECK(SUCCEEDED(pRoActivateInstance(c, &sr0)) && sr0, "Activate SpeechRecognizer");
        pWindowsDeleteString(c);
        if (sr0) {
            void *sr = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface(sr0, &IID_ISpeechRec_t, &sr)) && sr) {
                void *con = NULL, *view = NULL;
                CHECK(SUCCEEDED(VT(sr, SRV)->get_Constraints(sr, &con)) && con, "get_Constraints");
                if (con) {
                    CHECK(SUCCEEDED(VT(con, VecV)->GetView(con, &view)) && view, "Constraints::GetView");
                    if (view) {
                        UINT32 sz = 99;
                        CHECK(SUCCEEDED(VT(view, VecV)->get_Size(view, &sz)) && sz == 0, "Constraints view size==0");
                        IUnknown_Release((IUnknown *)view);
                    }
                    IUnknown_Release((IUnknown *)con);
                }
                void *to = NULL, *ui = NULL;
                CHECK(SUCCEEDED(VT(sr, SRV)->get_Timeouts(sr, &to)) && to, "get_Timeouts");
                if (to) {
                    void *ti = NULL;
                    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)to, &IID_ISpeechTimeouts_t, &ti)) && ti, "QI ISpeechRecognizerTimeouts");
                    if (ti) {
                        INT64 v = 0;
                        CHECK(SUCCEEDED(VT(ti, TMV)->get_Initial(ti, &v)) && v == 50000000LL, "InitialSilence default 5s");
                        CHECK(VT(ti, TMV)->put_Initial(ti, -1) == E_INVALIDARG, "Negative timeout rejected");
                        CHECK(SUCCEEDED(VT(ti, TMV)->put_Initial(ti, 20000000LL)) && SUCCEEDED(VT(ti, TMV)->get_Initial(ti, &v)) && v == 20000000LL, "Timeout roundtrip");
                        IUnknown_Release((IUnknown *)ti);
                    }
                    IUnknown_Release((IUnknown *)to);
                }
                CHECK(SUCCEEDED(VT(sr, SRV)->get_UIOptions(sr, &ui)) && ui, "get_UIOptions");
                if (ui) {
                    void *uii = NULL;
                    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ui, &IID_ISpeechUIOpts_t, &uii)) && uii, "QI ISpeechRecognizerUIOptions");
                    if (uii) {
                        HSTRING_ ex = mk_hstr(L"Say hello"), got = NULL; BYTE cf = 1;
                        CHECK(SUCCEEDED(VT(uii, UIV)->put_Ex(uii, ex)) && SUCCEEDED(VT(uii, UIV)->get_Ex(uii, &got)) && hstr_eq(got, L"Say hello"), "UIOptions ExampleText");
                        CHECK(SUCCEEDED(VT(uii, UIV)->put_Cf(uii, 0)) && SUCCEEDED(VT(uii, UIV)->get_Cf(uii, &cf)) && cf == 0, "UIOptions ShowConfirmation");
                        if (got) pWindowsDeleteString(got);
                        pWindowsDeleteString(ex);
                        IUnknown_Release((IUnknown *)uii);
                    }
                    IUnknown_Release((IUnknown *)ui);
                }
                IAsyncOpPtr_t *rop = NULL;
                CHECK(SUCCEEDED(VT(sr, SRV)->RecognizeAsync(sr, &rop)) && rop, "RecognizeAsync");
                if (rop) {
                    void *res = NULL;
                    CHECK(SUCCEEDED(rop->lpVtbl->GetResults(rop, &res)) && res, "RecognizeAsync GetResults");
                    if (res) {
                        void *ri = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res, &IID_ISpeechResult_t, &ri)) && ri) {
                            INT32 st = 0, conf = 0;
                            CHECK(SUCCEEDED(VT(ri, RESV)->get_Status(ri, &st)) && st == 6, "SpeechResult Status==6");
                            CHECK(SUCCEEDED(VT(ri, RESV)->get_Confidence(ri, &conf)) && conf == 3, "SpeechResult Confidence==3");
                            void *alts = NULL;
                            CHECK(SUCCEEDED(VT(ri, RESV)->GetAlternates(ri, 4, &alts)) && alts, "SpeechResult GetAlternates");
                            if (alts) {
                                static const GUID kVecAlt = { 0x0e37810f, 0x1de6, 0x5199, { 0x83,0x3f,0x5a,0x6b,0x0b,0xd9,0x1e,0x23 } };
                                static const GUID kItAlt  = { 0x0d9b7b48, 0x98a1, 0x5b22, { 0x9a,0x66,0x6f,0x81,0x2f,0x59,0x47,0xaa } };
                                static const GUID kIrAlt  = { 0x20756dd2, 0x6d3f, 0x5409, { 0x84,0x6a,0x0f,0x0f,0x01,0xd7,0xbf,0x9a } };
                                typedef struct { void *a[6]; HRESULT (WINAPI *First)(void *, void **); } ItbV;
                                void *vv = NULL, *ib = NULL;
                                CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)alts, &kVecAlt, &vv)) && vv, "GetAlternates QI IVectorView<SpeechRecognitionResult>");
                                if (vv) {
                                    UINT32 asz = 99;
                                    CHECK(SUCCEEDED(VT(vv, VecV)->get_Size(vv, &asz)) && asz == 0, "GetAlternates size==0");
                                    IUnknown_Release((IUnknown *)vv);
                                }
                                CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)alts, &kItAlt, &ib)) && ib, "GetAlternates QI IIterable<SpeechRecognitionResult>");
                                if (ib) {
                                    void *it = NULL;
                                    CHECK(SUCCEEDED(VT(ib, ItbV)->First(ib, &it)) && it, "GetAlternates First()");
                                    if (it) {
                                        void *itq = NULL;
                                        CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)it, &kIrAlt, &itq)) && itq, "GetAlternates QI IIterator<SpeechRecognitionResult>");
                                        if (itq) IUnknown_Release((IUnknown *)itq);
                                        IUnknown_Release((IUnknown *)it);
                                    }
                                    IUnknown_Release((IUnknown *)ib);
                                }
                                IUnknown_Release((IUnknown *)alts);
                            }
                            IUnknown_Release((IUnknown *)ri);
                        }
                        IUnknown_Release((IUnknown *)res);
                    }
                    rop->lpVtbl->Release(rop);
                }
                IUnknown_Release((IUnknown *)sr);
            }
            IUnknown_Release(sr0);
        }
    }

    /* AppCapability::RequestAccessForCapabilitiesAsync */
    {
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *ReqCaps)(void *, IUnknown *, IAsyncOpPtr_t **);
            HRESULT (WINAPI *ReqCapsForUser)(void *, IUnknown *, IUnknown *, IAsyncOpPtr_t **);
        } ACV;
        typedef struct {
            void *u[6];
            HRESULT (WINAPI *Lookup)(void *, HSTRING_, INT32 *);
            HRESULT (WINAPI *get_Size)(void *, UINT32 *);
            HRESULT (WINAPI *HasKey)(void *, HSTRING_, BYTE *);
            HRESULT (WINAPI *Split)(void *, void **, void **);
        } MVV;
        /* Use GlobalizationPreferences::Languages (a real IIterable<HSTRING>) as input */
        static const GUID IID_IGlobPref = { 0x01bf4326, 0xed37, 0x4e96, { 0xb0,0xe9,0xc1,0x34,0x0d,0x1e,0xa1,0x58 } };
        typedef struct { void *u[6]; void *m[2]; HRESULT (WINAPI *get_Languages)(void *, void **); } GPV;
        HSTRING_ cg = mk_hstr(L"Windows.System.UserProfile.GlobalizationPreferences");
        void *gp = NULL, *langs = NULL;
        if (SUCCEEDED(pRoGetActivationFactory(cg, &IID_IGlobPref, &gp)) && gp) {
            VT(gp, GPV)->get_Languages(gp, &langs);
            IUnknown_Release((IUnknown *)gp);
        }
        pWindowsDeleteString(cg);

        HSTRING_ ca = mk_hstr(L"Windows.Security.Authorization.AppCapabilityAccess.AppCapability");
        void *st = NULL;
        CHECK(SUCCEEDED(pRoGetActivationFactory(ca, &IID_IAppCapStatics_t, &st)) && st, "AppCapability statics");
        pWindowsDeleteString(ca);
        if (st && langs) {
            IAsyncOpPtr_t *op = NULL;
            CHECK(VT(st, ACV)->ReqCaps(st, NULL, &op) == E_INVALIDARG, "ReqCaps(NULL)");
            CHECK(SUCCEEDED(VT(st, ACV)->ReqCaps(st, (IUnknown *)langs, &op)) && op, "RequestAccessForCapabilitiesAsync");
            if (op) {
                void *res = NULL;
                CHECK(SUCCEEDED(op->lpVtbl->GetResults(op, &res)) && res, "ReqCaps GetResults");
                if (res) {
                    void *mv = NULL;
                    CHECK(SUCCEEDED(IUnknown_QueryInterface((IUnknown *)res, &IID_IMapView_AppCap_t, &mv)) && mv, "QI IMapView<HSTRING,AppCapStatus>");
                    if (mv) {
                        UINT32 sz = 0;
                        CHECK(SUCCEEDED(VT(mv, MVV)->get_Size(mv, &sz)) && sz >= 1, "AppCap MapView size=%u", sz);
                        HSTRING_ hmiss = mk_hstr(L"__no_such_cap__");
                        INT32 outv = 777;
                        HRESULT lhr = VT(mv, MVV)->Lookup(mv, hmiss, &outv);
                        CHECK(lhr == (HRESULT)0x8000000B && outv == 0, "AppCap MapView Lookup miss zeroes *v hr=0x%lx v=%d", (unsigned long)lhr, (int)outv);
                        pWindowsDeleteString(hmiss);
                        IUnknown_Release((IUnknown *)mv);
                    }
                    IUnknown_Release((IUnknown *)res);
                }
                op->lpVtbl->Release(op);
            }
        }
        if (langs) IUnknown_Release((IUnknown *)langs);
        if (st) IUnknown_Release((IUnknown *)st);
    }
}

static void test_pkgmgr_and_storage_folder(void)
{
    typedef struct {
        void *u[6];
        HRESULT (WINAPI *AddPkg)(void *, IUnknown *, IUnknown *, UINT32, IAsyncOpPtr_t **);
        HRESULT (WINAPI *UpdatePkg)(void *, IUnknown *, IUnknown *, UINT32, IAsyncOpPtr_t **);
        HRESULT (WINAPI *RemovePkg)(void *, HSTRING_, IAsyncOpPtr_t **);
        HRESULT (WINAPI *StagePkg)(void *, IUnknown *, IUnknown *, IAsyncOpPtr_t **);
        HRESULT (WINAPI *RegisterPkg)(void *, IUnknown *, IUnknown *, UINT32, IAsyncOpPtr_t **);
        HRESULT (WINAPI *FindPackages)(void *, void **);
        void *m2[3];
        HRESULT (WINAPI *FindUsers)(void *, HSTRING_, void **);
        HRESULT (WINAPI *SetPackageState)(void *, HSTRING_, INT32);
        void *m3;
        HRESULT (WINAPI *CleanupPkgForUser)(void *, HSTRING_, HSTRING_, IAsyncOpPtr_t **);
    } PMV;
    typedef struct {
        void *u[6];
        HRESULT (WINAPI *RemovePkgOpts)(void *, HSTRING_, UINT32, IAsyncOpPtr_t **);
        HRESULT (WINAPI *StagePkgOpts)(void *, IUnknown *, IUnknown *, UINT32, IAsyncOpPtr_t **);
        HRESULT (WINAPI *RegByFullName)(void *, HSTRING_, IUnknown *, UINT32, IAsyncOpPtr_t **);
        void *f[6];
        HRESULT (WINAPI *StageUserData)(void *, HSTRING_, IAsyncOpPtr_t **);
    } PM2V;
    typedef struct { void *u[6]; HRESULT (WINAPI *First)(void *, void **); } ItblV;
    typedef struct { void *u[6]; HRESULT (WINAPI *get_Current)(void *, void **); } ItorV;
    typedef struct { void *u[6]; void *get_Id; HRESULT (WINAPI *get_InstalledLocation)(void *, void **); } PkgV;
    typedef struct { void *u[6]; HRESULT (WINAPI *get_Status)(void *, void **); void *dt; HRESULT (WINAPI *GetAppListEntriesAsync)(void *, IAsyncOpPtr_t **); } Pkg3V;
    typedef struct { void *u[6]; HRESULT (WINAPI *VerifyIsOK)(void *, BYTE *); HRESULT (WINAPI *get_NotAvailable)(void *, BYTE *); } PSZV;
    typedef struct { void *u[6]; HRESULT (WINAPI *GetAt)(void *, UINT32, void **); HRESULT (WINAPI *get_Size)(void *, UINT32 *); } VVV;
    typedef struct { void *u[6]; HRESULT (WINAPI *get_DisplayInfo)(void *, void **); } ALEV;
    typedef struct { void *u[6]; HRESULT (WINAPI *get_DisplayName)(void *, HSTRING_ *); } ADIV;
    typedef struct {
        void *u[6];
        HRESULT (WINAPI *CreateFileDef)(void *, HSTRING_, IAsyncOpPtr_t **);
        HRESULT (WINAPI *CreateFile)(void *, HSTRING_, INT32, IAsyncOpPtr_t **);
        HRESULT (WINAPI *CreateFolderDef)(void *, HSTRING_, IAsyncOpPtr_t **);
        HRESULT (WINAPI *CreateFolder)(void *, HSTRING_, INT32, IAsyncOpPtr_t **);
        HRESULT (WINAPI *GetFileAsync)(void *, HSTRING_, IAsyncOpPtr_t **);
        HRESULT (WINAPI *GetFolderAsync)(void *, HSTRING_, IAsyncOpPtr_t **);
        HRESULT (WINAPI *GetItemAsync)(void *, HSTRING_, IAsyncOpPtr_t **);
        HRESULT (WINAPI *GetFilesAsync)(void *, IAsyncOpPtr_t **);
        HRESULT (WINAPI *GetFoldersAsync)(void *, IAsyncOpPtr_t **);
        HRESULT (WINAPI *GetItemsAsync)(void *, IAsyncOpPtr_t **);
    } SFV;

    HSTRING_ c = mk_hstr(L"Windows.Management.Deployment.PackageManager");
    IUnknown *pm0 = NULL;
    CHECK(SUCCEEDED(pRoActivateInstance(c, &pm0)) && pm0, "Activate PackageManager");
    pWindowsDeleteString(c);
    if (!pm0) return;

    void *pm = NULL, *pm2 = NULL;
    CHECK(SUCCEEDED(IUnknown_QueryInterface(pm0, &IID_IPkgMgr_t, &pm)) && pm, "QI IPackageManager");
    CHECK(SUCCEEDED(IUnknown_QueryInterface(pm0, &IID_IPkgMgr2_t, &pm2)) && pm2, "QI IPackageManager2");

    /* PackageManager methods */
    HSTRING_ hfn = mk_hstr(L"FakePkg_1.0.0.0_x64__abc");
    void *users = NULL; IAsyncOpPtr_t *dop = NULL;
    CHECK(SUCCEEDED(VT(pm, PMV)->FindUsers(pm, hfn, &users)) && users, "PackageManager::FindUsers");
    if (users) IUnknown_Release((IUnknown *)users);
    CHECK(SUCCEEDED(VT(pm, PMV)->SetPackageState(pm, hfn, 0)), "PackageManager::SetPackageState");
    CHECK(VT(pm, PMV)->SetPackageState(pm, hfn, 99) == E_INVALIDARG, "SetPackageState invalid state");
    CHECK(SUCCEEDED(VT(pm, PMV)->CleanupPkgForUser(pm, hfn, NULL, &dop)) && dop, "CleanupPackageForUserAsync");
    if (dop) dop->lpVtbl->Release(dop);
    CHECK(SUCCEEDED(VT(pm2, PM2V)->RemovePkgOpts(pm2, hfn, 0, &dop)) && dop, "RemovePackageWithOptionsAsync");
    if (dop) dop->lpVtbl->Release(dop);
    CHECK(SUCCEEDED(VT(pm2, PM2V)->RegByFullName(pm2, hfn, NULL, 0, &dop)) && dop, "RegisterPackageByFullNameAsync");
    if (dop) dop->lpVtbl->Release(dop);
    CHECK(SUCCEEDED(VT(pm2, PM2V)->StageUserData(pm2, hfn, &dop)) && dop, "StageUserDataAsync");
    if (dop) dop->lpVtbl->Release(dop);
    pWindowsDeleteString(hfn);

    /* Package3::get_Status & AppListEntry::get_DisplayInfo */
    void *pkgs = NULL, *itor = NULL, *pkg = NULL;
    if (SUCCEEDED(VT(pm, PMV)->FindPackages(pm, &pkgs)) && pkgs) {
        if (SUCCEEDED(VT(pkgs, ItblV)->First(pkgs, &itor)) && itor) {
            if (SUCCEEDED(VT(itor, ItorV)->get_Current(itor, &pkg)) && pkg) {
                void *pkg3 = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)pkg, &IID_IPkg3_t, &pkg3)) && pkg3) {
                    void *pst = NULL;
                    CHECK(SUCCEEDED(VT(pkg3, Pkg3V)->get_Status(pkg3, &pst)) && pst, "Package3::get_Status");
                    if (pst) {
                        void *psi = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)pst, &IID_IPkgStatus_t, &psi)) && psi) {
                            BYTE ok = 0, na = 1;
                            CHECK(SUCCEEDED(VT(psi, PSZV)->VerifyIsOK(psi, &ok)) && ok == 1, "PackageStatus::VerifyIsOK==1");
                            CHECK(SUCCEEDED(VT(psi, PSZV)->get_NotAvailable(psi, &na)) && na == 0, "PackageStatus::NotAvailable==0");
                            IUnknown_Release((IUnknown *)psi);
                        }
                        IUnknown_Release((IUnknown *)pst);
                    }
                    IAsyncOpPtr_t *eop = NULL;
                    if (SUCCEEDED(VT(pkg3, Pkg3V)->GetAppListEntriesAsync(pkg3, &eop)) && eop) {
                        void *vv = NULL, *entry = NULL;
                        if (SUCCEEDED(eop->lpVtbl->GetResults(eop, &vv)) && vv) {
                            if (SUCCEEDED(VT(vv, VVV)->GetAt(vv, 0, &entry)) && entry) {
                                void *di = NULL;
                                CHECK(SUCCEEDED(VT(entry, ALEV)->get_DisplayInfo(entry, &di)) && di, "AppListEntry::get_DisplayInfo");
                                if (di) {
                                    void *adi = NULL;
                                    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)di, &IID_IAppDisplayInfo_t, &adi)) && adi) {
                                        HSTRING_ dn = NULL;
                                        CHECK(SUCCEEDED(VT(adi, ADIV)->get_DisplayName(adi, &dn)) && dn != NULL, "DisplayInfo::get_DisplayName");
                                        if (dn) pWindowsDeleteString(dn);
                                        IUnknown_Release((IUnknown *)adi);
                                    }
                                    IUnknown_Release((IUnknown *)di);
                                }
                                IUnknown_Release((IUnknown *)entry);
                            }
                            IUnknown_Release((IUnknown *)vv);
                        }
                        eop->lpVtbl->Release(eop);
                    }
                    IUnknown_Release((IUnknown *)pkg3);
                }
                IUnknown_Release((IUnknown *)pkg);
            }
            IUnknown_Release((IUnknown *)itor);
        }
        IUnknown_Release((IUnknown *)pkgs);
    }

    /* Register a temp dev manifest so we get a StorageFolderItemImpl rooted in our temp dir! */
    WCHAR dir[MAX_PATH], man[MAX_PATH];
    make_temp_dir(dir, MAX_PATH);
    _snwprintf(man, MAX_PATH, L"%s\\AppxManifest.xml", dir);
    write_file_bytes(man,
        "<?xml version=\"1.0\"?><Package><Identity Name=\"TestTempPkg\" Publisher=\"CN=Test\" Version=\"1.0.0.0\"/></Package>");

    HSTRING_ huc = mk_hstr(L"Windows.Foundation.Uri");
    IUriFactory_t *uf = NULL;
    if (SUCCEEDED(pRoGetActivationFactory(huc, &IID_IUriFactory_t, (void **)&uf)) && uf) {
        WCHAR ubuf[MAX_PATH + 32];
        wcscpy(ubuf, L"file:///");
        size_t b = wcslen(ubuf);
        for (size_t i = 0; man[i] && b + i + 1 < MAX_PATH + 32; ++i) ubuf[b + i] = (man[i] == L'\\') ? L'/' : man[i];
        ubuf[b + wcslen(man)] = 0;
        HSTRING_ hu = mk_hstr(ubuf);
        IUnknown *uobj = NULL;
        if (SUCCEEDED(uf->lpVtbl->CreateUri(uf, hu, &uobj)) && uobj) {
            IAsyncOpPtr_t *rop = NULL;
            CHECK(SUCCEEDED(VT(pm, PMV)->RegisterPkg(pm, uobj, NULL, 0, &rop)) && rop, "RegisterPackageAsync temp dir");
            if (rop) rop->lpVtbl->Release(rop);

            /* UpdatePackageAsync & StagePackageAsync */
            CHECK(SUCCEEDED(VT(pm, PMV)->UpdatePkg(pm, uobj, NULL, 0, &rop)) && rop, "UpdatePackageAsync");
            if (rop) rop->lpVtbl->Release(rop);
            CHECK(SUCCEEDED(VT(pm, PMV)->StagePkg(pm, uobj, NULL, &rop)) && rop, "StagePackageAsync");
            if (rop) rop->lpVtbl->Release(rop);
            IUnknown_Release(uobj);
        }
        pWindowsDeleteString(hu);
        uf->lpVtbl->Release(uf);
    }
    pWindowsDeleteString(huc);

    /* Find our registered package and exercise ALL 15 StorageFolderItemImpl methods! */
    typedef struct { void *u[6]; void *m[7]; HRESULT (WINAPI *FindByNP)(void *, HSTRING_, HSTRING_, void **); } PMF;
    HSTRING_ hname = mk_hstr(L"TestTempPkg"), hpub = mk_hstr(L"CN=Test");
    void *fpkgs = NULL;
    if (SUCCEEDED(VT(pm, PMF)->FindByNP(pm, hname, hpub, &fpkgs)) && fpkgs) {
        void *it = NULL, *p = NULL;
        if (SUCCEEDED(VT(fpkgs, ItblV)->First(fpkgs, &it)) && it) {
            if (SUCCEEDED(VT(it, ItorV)->get_Current(it, &p)) && p) {
                void *sf = NULL;
                CHECK(SUCCEEDED(VT(p, PkgV)->get_InstalledLocation(p, &sf)) && sf, "get_InstalledLocation");
                if (sf) {
                    /* CreateFileAsync + CreateFolderAsync + GetFileAsync + GetFolderAsync + GetFiles/Folders/ItemsAsync */
                    HSTRING_ f1 = mk_hstr(L"alpha.txt"), d1 = mk_hstr(L"sub1");
                    IAsyncOpPtr_t *op = NULL;
                    void *sf_file = NULL, *sf_sub = NULL;
                    CHECK(SUCCEEDED(VT(sf, SFV)->CreateFileDef(sf, f1, &op)) && op && SUCCEEDED(op->lpVtbl->GetResults(op, &sf_file)) && sf_file, "StorageFolder::CreateFileAsync");
                    if (op) op->lpVtbl->Release(op);
                    CHECK(SUCCEEDED(VT(sf, SFV)->CreateFolderDef(sf, d1, &op)) && op && SUCCEEDED(op->lpVtbl->GetResults(op, &sf_sub)) && sf_sub, "StorageFolder::CreateFolderAsync");
                    if (op) op->lpVtbl->Release(op);

                    void *gotf = NULL, *gotd = NULL, *goti = NULL;
                    CHECK(SUCCEEDED(VT(sf, SFV)->GetFileAsync(sf, f1, &op)) && op && SUCCEEDED(op->lpVtbl->GetResults(op, &gotf)) && gotf, "StorageFolder::GetFileAsync");
                    if (op) op->lpVtbl->Release(op);
                    if (gotf) IUnknown_Release((IUnknown *)gotf);

                    CHECK(SUCCEEDED(VT(sf, SFV)->GetFolderAsync(sf, d1, &op)) && op && SUCCEEDED(op->lpVtbl->GetResults(op, &gotd)) && gotd, "StorageFolder::GetFolderAsync");
                    if (op) op->lpVtbl->Release(op);
                    if (gotd) IUnknown_Release((IUnknown *)gotd);

                    CHECK(SUCCEEDED(VT(sf, SFV)->GetItemAsync(sf, f1, &op)) && op && SUCCEEDED(op->lpVtbl->GetResults(op, &goti)) && goti, "StorageFolder::GetItemAsync");
                    if (op) op->lpVtbl->Release(op);
                    if (goti) {
                        /* Verify GetItemAsync directly returns IStorageItem vtable! */
                        IStorageItem_t *isi = (IStorageItem_t *)goti;
                        HSTRING_ iname = NULL;
                        CHECK(SUCCEEDED(isi->lpVtbl->get_Name(isi, &iname)) && hstr_eq(iname, L"alpha.txt"), "StorageFolder::GetItemAsync direct IStorageItem::get_Name");
                        if (iname) pWindowsDeleteString(iname);
                        IUnknown_Release((IUnknown *)goti);
                    }

                    /* CreateFolderAsync(OpenIfExists) on existing file must fail; path traversal rejected */
                    {
                        IAsyncOpPtr_t *badop = NULL;
                        void *badres = NULL;
                        CHECK(SUCCEEDED(VT(sf, SFV)->CreateFolder(sf, f1, 3 /* OpenIfExists */, &badop)) && badop && FAILED(badop->lpVtbl->GetResults(badop, &badres)), "CreateFolderAsync(OpenIfExists) fails on existing file");
                        if (badop) badop->lpVtbl->Release(badop);

                        HSTRING_ htrav = mk_hstr(L"..\\escape.txt"), hrootp = mk_hstr(L"C:\\Windows");
                        badop = NULL;
                        CHECK(VT(sf, SFV)->GetFileAsync(sf, htrav, &badop) == E_INVALIDARG && badop == NULL, "GetFileAsync rejects '..' traversal");
                        CHECK(VT(sf, SFV)->GetItemAsync(sf, hrootp, &badop) == E_INVALIDARG && badop == NULL, "GetItemAsync rejects rooted path");
                        pWindowsDeleteString(htrav); pWindowsDeleteString(hrootp);
                    }

                    /* StorageFileItemImpl::OpenTransactedWriteAsync returns IStorageStreamTransaction */
                    if (sf_file) {
                        IStorageFile_t *sfi = (IStorageFile_t *)sf_file;
                        IAsyncOpPtr_t *txop = NULL;
                        CHECK(SUCCEEDED(sfi->lpVtbl->OpenTransactedWriteAsync(sfi, &txop)) && txop, "pm IStorageFile::OpenTransactedWriteAsync");
                        if (txop) {
                            IStorageStreamTx_t *tx = NULL;
                            CHECK(SUCCEEDED(txop->lpVtbl->GetResults(txop, (void **)&tx)) && tx, "pm OpenTransactedWriteAsync GetResults");
                            if (tx) {
                                IUnknown *tx_q = NULL;
                                CHECK(SUCCEEDED(tx->lpVtbl->QueryInterface(tx, &IID_IStorageStreamTx_t, (void **)&tx_q)) && tx_q, "pm Tx QI IStorageStreamTransaction");
                                if (tx_q) IUnknown_Release(tx_q);
                                IUnknown *st = NULL;
                                CHECK(SUCCEEDED(tx->lpVtbl->get_Stream(tx, &st)) && st, "pm Tx::get_Stream");
                                if (st) IUnknown_Release(st);
                                IAsyncAct_t *cact = NULL;
                                CHECK(SUCCEEDED(tx->lpVtbl->CommitAsync(tx, &cact)) && cact && SUCCEEDED(cact->lpVtbl->GetResults(cact)), "pm Tx::CommitAsync");
                                if (cact) cact->lpVtbl->Release(cact);
                                IClosable_t *cl = NULL;
                                if (SUCCEEDED(tx->lpVtbl->QueryInterface(tx, &IID_IClosable_t, (void **)&cl)) && cl) {
                                    CHECK(SUCCEEDED(cl->lpVtbl->Close(cl)), "pm Tx::Close");
                                    cl->lpVtbl->Release(cl);
                                    st = NULL;
                                    CHECK(tx->lpVtbl->get_Stream(tx, &st) == (HRESULT)0x80000013 && st == NULL, "pm Tx::get_Stream after Close == RO_E_CLOSED");
                                }
                                tx->lpVtbl->Release(tx);
                            }
                            txop->lpVtbl->Release(txop);
                        }
                    }

                    void *vfiles = NULL, *vfolders = NULL, *vitems = NULL;
                    UINT32 nf = 0, nd = 0, ni = 0;
                    CHECK(SUCCEEDED(VT(sf, SFV)->GetFilesAsync(sf, &op)) && op && SUCCEEDED(op->lpVtbl->GetResults(op, &vfiles)) && vfiles && SUCCEEDED(VT(vfiles, VVV)->get_Size(vfiles, &nf)) && nf == 2, "GetFilesAsync count=%u", nf);
                    if (op) op->lpVtbl->Release(op);
                    if (vfiles) IUnknown_Release((IUnknown *)vfiles);

                    CHECK(SUCCEEDED(VT(sf, SFV)->GetFoldersAsync(sf, &op)) && op && SUCCEEDED(op->lpVtbl->GetResults(op, &vfolders)) && vfolders && SUCCEEDED(VT(vfolders, VVV)->get_Size(vfolders, &nd)) && nd == 1, "GetFoldersAsync count=%u", nd);
                    if (op) op->lpVtbl->Release(op);
                    if (vfolders) IUnknown_Release((IUnknown *)vfolders);

                    CHECK(SUCCEEDED(VT(sf, SFV)->GetItemsAsync(sf, &op)) && op && SUCCEEDED(op->lpVtbl->GetResults(op, &vitems)) && vitems && SUCCEEDED(VT(vitems, VVV)->get_Size(vitems, &ni)) && ni == 3, "GetItemsAsync count=%u", ni);
                    if (op) op->lpVtbl->Release(op);
                    if (vitems) {
                        void *it0 = NULL;
                        if (SUCCEEDED(VT(vitems, VVV)->GetAt(vitems, 0, &it0)) && it0) {
                            HSTRING_ in0 = NULL;
                            CHECK(SUCCEEDED(((IStorageItem_t *)it0)->lpVtbl->get_Name((IStorageItem_t *)it0, &in0)) && in0 != NULL, "GetItemsAsync[0] direct IStorageItem::get_Name");
                            if (in0) pWindowsDeleteString(in0);
                            IUnknown_Release((IUnknown *)it0);
                        }
                        IUnknown_Release((IUnknown *)vitems);
                    }

                    /* StorageFolder::GetBasicPropertiesAsync + RenameAsync + DeleteAsync on subfolder */
                    IStorageItem_t *sub_si = NULL;
                    if (sf_sub && SUCCEEDED(IUnknown_QueryInterface((IUnknown *)sf_sub, &IID_IStorageItem_t, (void **)&sub_si)) && sub_si) {
                        IAsyncOpPtr_t *bpop = NULL; void *bp = NULL;
                        CHECK(SUCCEEDED(sub_si->lpVtbl->GetBasicPropertiesAsync(sub_si, &bpop)) && bpop && SUCCEEDED(bpop->lpVtbl->GetResults(bpop, &bp)) && bp, "StorageFolder::GetBasicPropertiesAsync");
                        if (bp) IUnknown_Release((IUnknown *)bp);
                        if (bpop) bpop->lpVtbl->Release(bpop);

                        HSTRING_ d2 = mk_hstr(L"sub2");
                        IAsyncAct_t *act = NULL;
                        CHECK(SUCCEEDED(sub_si->lpVtbl->RenameAsyncDefault(sub_si, d2, &act)) && act && SUCCEEDED(act->lpVtbl->GetResults(act)), "StorageFolder::RenameAsync");
                        if (act) act->lpVtbl->Release(act);
                        pWindowsDeleteString(d2);

                        CHECK(SUCCEEDED(sub_si->lpVtbl->DeleteAsyncDefault(sub_si, &act)) && act && SUCCEEDED(act->lpVtbl->GetResults(act)), "StorageFolder::DeleteAsync");
                        if (act) act->lpVtbl->Release(act);
                        sub_si->lpVtbl->Release(sub_si);
                    }

                    /* SaveToFileAsync test on unified XmlDocument using sf_file! */
                    if (sf_file) {
                        HSTRING_ xcls = mk_hstr(L"Windows.Data.Xml.Dom.XmlDocument");
                        IUnknown *xdoc = NULL;
                        if (SUCCEEDED(pRoActivateInstance(xcls, &xdoc)) && xdoc) {
                            typedef struct { void *u[6]; HRESULT (WINAPI *LoadXml)(void *, HSTRING_); void *s; HRESULT (WINAPI *SaveToFileAsync)(void *, IUnknown *, IAsyncAct_t **); } XIOV;
                            void *xio = NULL;
                            if (SUCCEEDED(IUnknown_QueryInterface(xdoc, &IID_IXmlDocumentIO_t, &xio)) && xio) {
                                HSTRING_ hxml = mk_hstr(L"<saved id=\"s1\">ok</saved>");
                                IAsyncAct_t *sact = NULL;
                                CHECK(SUCCEEDED(VT(xio, XIOV)->LoadXml(xio, hxml)), "LoadXml for SaveToFileAsync");
                                CHECK(SUCCEEDED(VT(xio, XIOV)->SaveToFileAsync(xio, (IUnknown *)sf_file, &sact)) && sact && SUCCEEDED(sact->lpVtbl->GetResults(sact)), "XmlDocument::SaveToFileAsync");
                                if (sact) sact->lpVtbl->Release(sact);
                                pWindowsDeleteString(hxml);
                                IUnknown_Release((IUnknown *)xio);
                            }
                            IUnknown_Release(xdoc);
                        }
                        pWindowsDeleteString(xcls);

                        /* Verify saved XML bytes on disk */
                        WCHAR fpath_alpha[MAX_PATH];
                        _snwprintf(fpath_alpha, MAX_PATH, L"%s\\alpha.txt", dir);
                        HANDLE hf = CreateFileW(fpath_alpha, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                        char rbuf[128] = { 0 }; DWORD gotb = 0;
                        if (hf != INVALID_HANDLE_VALUE) { ReadFile(hf, rbuf, sizeof(rbuf) - 1, &gotb, NULL); CloseHandle(hf); }
                        CHECK(strstr(rbuf, "<saved id=\"s1\">ok</saved>") != NULL, "SaveToFileAsync wrote XML: '%s'", rbuf);

                        IStorageItem_t *fsi = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)sf_file, &IID_IStorageItem_t, (void **)&fsi)) && fsi) {
                            IAsyncAct_t *da = NULL;
                            CHECK(SUCCEEDED(fsi->lpVtbl->DeleteAsyncDefault(fsi, &da)) && da && SUCCEEDED(da->lpVtbl->GetResults(da)), "StorageFile::DeleteAsync");
                            if (da) da->lpVtbl->Release(da);
                            fsi->lpVtbl->Release(fsi);
                        }
                        IUnknown_Release((IUnknown *)sf_file);
                    }
                    if (sf_sub) IUnknown_Release((IUnknown *)sf_sub);
                    pWindowsDeleteString(f1); pWindowsDeleteString(d1);
                    IUnknown_Release((IUnknown *)sf);
                }
                IUnknown_Release((IUnknown *)p);
            }
            IUnknown_Release((IUnknown *)it);
        }
        IUnknown_Release((IUnknown *)fpkgs);
    }
    pWindowsDeleteString(hname); pWindowsDeleteString(hpub);
    IUnknown_Release((IUnknown *)pm2);
    IUnknown_Release((IUnknown *)pm);
    IUnknown_Release(pm0);

    DeleteFileW(man);
    RemoveDirectoryW(dir);
}

static void test_xml_dom_and_toast(void)
{
    typedef struct {
        void *u[6];
        HRESULT (WINAPI *get_Doctype)(void *, void **);
        HRESULT (WINAPI *get_Implementation)(void *, void **);
        HRESULT (WINAPI *get_DocumentElement)(void *, void **);
        HRESULT (WINAPI *CreateElement)(void *, HSTRING_, void **);
        HRESULT (WINAPI *CreateDocumentFragment)(void *, void **);
        HRESULT (WINAPI *CreateTextNode)(void *, HSTRING_, void **);
        HRESULT (WINAPI *CreateComment)(void *, HSTRING_, void **);
        HRESULT (WINAPI *CreatePI)(void *, HSTRING_, HSTRING_, void **);
        HRESULT (WINAPI *CreateAttribute)(void *, HSTRING_, void **);
        HRESULT (WINAPI *CreateEntityRef)(void *, HSTRING_, void **);
        HRESULT (WINAPI *GetElementsByTagName)(void *, HSTRING_, void **);
        HRESULT (WINAPI *CreateCData)(void *, HSTRING_, void **);
        HRESULT (WINAPI *get_DocumentUri)(void *, HSTRING_ *);
        HRESULT (WINAPI *CreateAttributeNS)(void *, IUnknown *, HSTRING_, void **);
        HRESULT (WINAPI *CreateElementNS)(void *, IUnknown *, HSTRING_, void **);
        HRESULT (WINAPI *GetElementById)(void *, HSTRING_, void **);
        HRESULT (WINAPI *ImportNode)(void *, void *, BYTE, void **);
    } XDocV;
    typedef struct {
        void *u[6];
        HRESULT (WINAPI *get_NodeValue)(void *, void **);
        HRESULT (WINAPI *put_NodeValue)(void *, IUnknown *);
        HRESULT (WINAPI *get_NodeType)(void *, INT32 *);
        HRESULT (WINAPI *get_NodeName)(void *, HSTRING_ *);
        HRESULT (WINAPI *get_ParentNode)(void *, void **);
        HRESULT (WINAPI *get_ChildNodes)(void *, void **);
        HRESULT (WINAPI *get_FirstChild)(void *, void **);
        HRESULT (WINAPI *get_LastChild)(void *, void **);
        HRESULT (WINAPI *get_PreviousSibling)(void *, void **);
        HRESULT (WINAPI *get_NextSibling)(void *, void **);
        HRESULT (WINAPI *get_Attributes)(void *, void **);
        HRESULT (WINAPI *HasChildNodes)(void *, BYTE *);
        HRESULT (WINAPI *get_OwnerDocument)(void *, void **);
        HRESULT (WINAPI *InsertBefore)(void *, void *, void *, void **);
        HRESULT (WINAPI *ReplaceChild)(void *, void *, void *, void **);
        HRESULT (WINAPI *RemoveChild)(void *, void *, void **);
        HRESULT (WINAPI *AppendChild)(void *, void *, void **);
        HRESULT (WINAPI *CloneNode)(void *, BYTE, void **);
        HRESULT (WINAPI *get_NamespaceUri)(void *, void **);
        HRESULT (WINAPI *get_LocalName)(void *, void **);
        HRESULT (WINAPI *get_Prefix)(void *, void **);
        HRESULT (WINAPI *Normalize)(void *);
        HRESULT (WINAPI *put_Prefix)(void *, IUnknown *);
    } XNodeV;
    typedef struct {
        void *u[6];
        HRESULT (WINAPI *get_TagName)(void *, HSTRING_ *);
        HRESULT (WINAPI *GetAttribute)(void *, HSTRING_, HSTRING_ *);
        HRESULT (WINAPI *SetAttribute)(void *, HSTRING_, HSTRING_);
        HRESULT (WINAPI *RemoveAttribute)(void *, HSTRING_);
        HRESULT (WINAPI *GetAttributeNode)(void *, HSTRING_, void **);
        HRESULT (WINAPI *SetAttributeNode)(void *, IUnknown *, void **);
        HRESULT (WINAPI *RemoveAttributeNode)(void *, IUnknown *, void **);
        HRESULT (WINAPI *GetElementsByTagName)(void *, HSTRING_, void **);
        HRESULT (WINAPI *SetAttributeNS)(void *, IUnknown *, HSTRING_, HSTRING_);
        HRESULT (WINAPI *GetAttributeNS)(void *, IUnknown *, HSTRING_, HSTRING_ *);
        HRESULT (WINAPI *RemoveAttributeNS)(void *, IUnknown *, HSTRING_);
        HRESULT (WINAPI *SetAttributeNodeNS)(void *, IUnknown *, void **);
        HRESULT (WINAPI *GetAttributeNodeNS)(void *, IUnknown *, HSTRING_, void **);
    } XElemV;
    typedef struct { void *u[6]; HRESULT (WINAPI *get_Length)(void *, UINT32 *); HRESULT (WINAPI *Item)(void *, UINT32, void **); } XListV;
    typedef struct { void *u[6]; HRESULT (WINAPI *GetXml)(void *, HSTRING_ *); HRESULT (WINAPI *get_InnerText)(void *, HSTRING_ *); HRESULT (WINAPI *put_InnerText)(void *, HSTRING_); } XSerV;
    typedef struct { void *u[6]; HRESULT (WINAPI *HasFeature)(void *, HSTRING_, IUnknown *, BYTE *); } XImplV;
    typedef struct { void *u[6]; HRESULT (WINAPI *get_Name)(void *, HSTRING_ *); HRESULT (WINAPI *get_Specified)(void *, BYTE *); HRESULT (WINAPI *get_Value)(void *, HSTRING_ *); HRESULT (WINAPI *put_Value)(void *, HSTRING_); } XAttrV;
    typedef struct { void *u[6]; HRESULT (WINAPI *SplitText)(void *, UINT32, void **); } XTextV;
    typedef struct { void *u[6]; HRESULT (WINAPI *get_Target)(void *, HSTRING_ *); HRESULT (WINAPI *get_Data)(void *, HSTRING_ *); HRESULT (WINAPI *put_Data)(void *, HSTRING_); } XPIV;
    typedef struct {
        void *u[6]; HRESULT (WINAPI *get_Length)(void *, UINT32 *); HRESULT (WINAPI *Item)(void *, UINT32, void **);
        HRESULT (WINAPI *GetNamedItem)(void *, HSTRING_, void **);
        HRESULT (WINAPI *SetNamedItem)(void *, void *, void **);
        HRESULT (WINAPI *RemoveNamedItem)(void *, HSTRING_, void **);
    } XMapV;
    typedef struct { void *u[6]; void *m[12]; HRESULT (WINAPI *CreateString)(void *, HSTRING_, IUnknown **); } PVS;

    /* Helper: box an HSTRING into IPropertyValue */
    HSTRING_ hpvc = mk_hstr(L"Windows.Foundation.PropertyValue");
    void *pvst = NULL;
    pRoGetActivationFactory(hpvc, &IID_IPropValStatics_t, &pvst);
    pWindowsDeleteString(hpvc);

    /* ToastNotificationManager::GetTemplateContent now returns the unified full XmlDocument! */
    {
        typedef struct { void *u[6]; void *c1; void *c2; HRESULT (WINAPI *GetTemplateContent)(void *, INT32, void **); } TMV;
        HSTRING_ c = mk_hstr(L"Windows.UI.Notifications.ToastNotificationManager");
        void *tm = NULL, *tdoc = NULL;
        CHECK(SUCCEEDED(pRoGetActivationFactory(c, &IID_IToastMgrStatics_t, &tm)) && tm, "ToastNotificationManager statics");
        pWindowsDeleteString(c);
        if (tm) {
            CHECK(SUCCEEDED(VT(tm, TMV)->GetTemplateContent(tm, 5 /* ToastText02 */, &tdoc)) && tdoc, "GetTemplateContent");
            if (tdoc) {
                HSTRING_ ht = mk_hstr(L"text");
                void *list = NULL; UINT32 cnt = 0;
                CHECK(SUCCEEDED(VT(tdoc, XDocV)->GetElementsByTagName(tdoc, ht, &list)) && list, "Toast GetElementsByTagName");
                if (list) {
                    CHECK(SUCCEEDED(VT(list, XListV)->get_Length(list, &cnt)) && cnt == 2, "ToastText02 has 2 text nodes got %u", cnt);
                    void *n0 = NULL;
                    if (SUCCEEDED(VT(list, XListV)->Item(list, 0, &n0)) && n0) {
                        void *ser = NULL;
                        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)n0, &IID_IXmlNodeSer_t, &ser)) && ser) {
                            HSTRING_ hv = mk_hstr(L"Hello Toast"), got = NULL;
                            CHECK(SUCCEEDED(VT(ser, XSerV)->put_InnerText(ser, hv)) && SUCCEEDED(VT(ser, XSerV)->get_InnerText(ser, &got)) && hstr_eq(got, L"Hello Toast"), "Toast text node InnerText");
                            if (got) pWindowsDeleteString(got);
                            pWindowsDeleteString(hv);
                            IUnknown_Release((IUnknown *)ser);
                        }
                        IUnknown_Release((IUnknown *)n0);
                    }
                    IUnknown_Release((IUnknown *)list);
                }
                pWindowsDeleteString(ht);
                IUnknown_Release((IUnknown *)tdoc);
            }
            IUnknown_Release((IUnknown *)tm);
        }
    }

    /* Full XmlDocument DOM manipulation */
    HSTRING_ xc = mk_hstr(L"Windows.Data.Xml.Dom.XmlDocument");
    IUnknown *doc0 = NULL;
    CHECK(SUCCEEDED(pRoActivateInstance(xc, &doc0)) && doc0, "Activate XmlDocument");
    pWindowsDeleteString(xc);
    if (!doc0) { if (pvst) IUnknown_Release((IUnknown *)pvst); return; }

    void *doc = NULL;
    CHECK(SUCCEEDED(IUnknown_QueryInterface(doc0, &IID_IXmlDocument_t, &doc)) && doc, "QI IXmlDocument");

    /* get_Implementation */
    void *impl = NULL;
    CHECK(SUCCEEDED(VT(doc, XDocV)->get_Implementation(doc, &impl)) && impl, "get_Implementation");
    if (impl) {
        void *di = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)impl, &IID_IXmlDomImpl_t, &di)) && di) {
            HSTRING_ hf = mk_hstr(L"XML"), hbad = mk_hstr(L"Bogus");
            BYTE sup = 0;
            CHECK(SUCCEEDED(VT(di, XImplV)->HasFeature(di, hf, NULL, &sup)) && sup == 1, "HasFeature(XML)==1");
            CHECK(SUCCEEDED(VT(di, XImplV)->HasFeature(di, hbad, NULL, &sup)) && sup == 0, "HasFeature(Bogus)==0");
            pWindowsDeleteString(hf); pWindowsDeleteString(hbad);
            IUnknown_Release((IUnknown *)di);
        }
        IUnknown_Release((IUnknown *)impl);
    }

    /* Create all node types + tree ops + attributes + NS + CloneNode + ImportNode */
    HSTRING_ hroot = mk_hstr(L"root"), hitem = mk_hstr(L"item"), hsub = mk_hstr(L"sub");
    HSTRING_ htxt = mk_hstr(L"HelloWorld"), hcom = mk_hstr(L"a comment"), hcd = mk_hstr(L"raw<data>");
    HSTRING_ hpi_t = mk_hstr(L"target"), hpi_d = mk_hstr(L"k=1"), hattr = mk_hstr(L"id"), hent = mk_hstr(L"amp");
    void *root = NULL, *el1 = NULL, *el2 = NULL, *frag = NULL, *tn = NULL, *cm = NULL, *pi = NULL, *at = NULL, *er = NULL, *cd = NULL;
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateElement(doc, hroot, &root)) && root, "CreateElement root");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateElement(doc, hitem, &el1)) && el1, "CreateElement item");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateElement(doc, hsub, &el2)) && el2, "CreateElement sub");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateDocumentFragment(doc, &frag)) && frag, "CreateDocumentFragment");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateTextNode(doc, htxt, &tn)) && tn, "CreateTextNode");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateComment(doc, hcom, &cm)) && cm, "CreateComment");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreatePI(doc, hpi_t, hpi_d, &pi)) && pi, "CreateProcessingInstruction");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateAttribute(doc, hattr, &at)) && at, "CreateAttribute");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateEntityRef(doc, hent, &er)) && er, "CreateEntityReference");
    CHECK(SUCCEEDED(VT(doc, XDocV)->CreateCData(doc, hcd, &cd)) && cd, "CreateCDataSection");

    /* PI get_Target/get_Data + Text SplitText + Attribute set/get/NamedNodeMap */
    if (pi) {
        HSTRING_ t = NULL, d = NULL;
        CHECK(SUCCEEDED(VT(pi, XPIV)->get_Target(pi, &t)) && hstr_eq(t, L"target"), "PI get_Target");
        CHECK(SUCCEEDED(VT(pi, XPIV)->get_Data(pi, &d)) && hstr_eq(d, L"k=1"), "PI get_Data");
        if (t) pWindowsDeleteString(t);
        if (d) pWindowsDeleteString(d);
    }
    if (at && root) {
        HSTRING_ hv = mk_hstr(L"r42"), got = NULL;
        CHECK(SUCCEEDED(VT(at, XAttrV)->put_Value(at, hv)) && SUCCEEDED(VT(at, XAttrV)->get_Value(at, &got)) && hstr_eq(got, L"r42"), "XmlAttribute Value");
        if (got) pWindowsDeleteString(got);
        pWindowsDeleteString(hv);
        void *prev = NULL, *gotn = NULL;
        CHECK(SUCCEEDED(VT(root, XElemV)->SetAttributeNode(root, (IUnknown *)at, &prev)) && prev == NULL, "SetAttributeNode");
        CHECK(SUCCEEDED(VT(root, XElemV)->GetAttributeNode(root, hattr, &gotn)) && gotn != NULL, "GetAttributeNode");
        if (gotn) IUnknown_Release((IUnknown *)gotn);

        /* RemoveAttributeNode refcount parity check */
        {
            HSTRING_ htmp = mk_hstr(L"tmpattr");
            void *ta = NULL, *tp = NULL, *tr = NULL;
            if (SUCCEEDED(VT(doc, XDocV)->CreateAttribute(doc, htmp, &ta)) && ta) {
                CHECK(SUCCEEDED(VT(root, XElemV)->SetAttributeNode(root, (IUnknown *)ta, &tp)) && tp == NULL, "SetAttributeNode tmp");
                CHECK(SUCCEEDED(VT(root, XElemV)->RemoveAttributeNode(root, (IUnknown *)ta, &tr)) && tr != NULL, "RemoveAttributeNode tmp");
                if (tr) IUnknown_Release((IUnknown *)tr);
                CHECK(IUnknown_Release((IUnknown *)ta) == 0, "RemoveAttributeNode exact refcount (no leak)");
            }
            pWindowsDeleteString(htmp);
        }

        /* SetAttributeNS / GetAttributeNS / RemoveAttributeNS */
        HSTRING_ hns = mk_hstr(L"urn:test"), hqn = mk_hstr(L"t:code"), hloc = mk_hstr(L"code"), hval = mk_hstr(L"99");
        IUnknown *pvns = NULL;
        if (pvst && SUCCEEDED(VT(pvst, PVS)->CreateString(pvst, hns, &pvns)) && pvns) {
            HSTRING_ gv = NULL;
            CHECK(SUCCEEDED(VT(root, XElemV)->SetAttributeNS(root, pvns, hqn, hval)), "SetAttributeNS");
            CHECK(SUCCEEDED(VT(root, XElemV)->GetAttributeNS(root, pvns, hloc, &gv)) && hstr_eq(gv, L"99"), "GetAttributeNS");
            if (gv) pWindowsDeleteString(gv);
            void *an = NULL;
            CHECK(SUCCEEDED(VT(root, XElemV)->GetAttributeNodeNS(root, pvns, hloc, &an)) && an != NULL, "GetAttributeNodeNS");
            if (an) IUnknown_Release((IUnknown *)an);
            CHECK(SUCCEEDED(VT(root, XElemV)->RemoveAttributeNS(root, pvns, hloc)), "RemoveAttributeNS");
            IUnknown_Release(pvns);
        }
        pWindowsDeleteString(hns); pWindowsDeleteString(hqn); pWindowsDeleteString(hloc); pWindowsDeleteString(hval);
    }

    /* Attach root to doc and manipulate children */
    void *dnode = NULL, *rnode = NULL, *e1node = NULL, *e2node = NULL, *tnode = NULL;
    IUnknown_QueryInterface((IUnknown *)doc, &IID_IXmlNode_t, &dnode);
    IUnknown_QueryInterface((IUnknown *)root, &IID_IXmlNode_t, &rnode);
    IUnknown_QueryInterface((IUnknown *)el1, &IID_IXmlNode_t, &e1node);
    IUnknown_QueryInterface((IUnknown *)el2, &IID_IXmlNode_t, &e2node);
    IUnknown_QueryInterface((IUnknown *)tn, &IID_IXmlNode_t, &tnode);

    if (dnode && rnode && e1node && e2node && tnode) {
        void *app = NULL;
        CHECK(SUCCEEDED(VT(dnode, XNodeV)->AppendChild(dnode, rnode, &app)) && app, "Doc::AppendChild(root)");
        if (app) IUnknown_Release((IUnknown *)app);
        CHECK(SUCCEEDED(VT(rnode, XNodeV)->AppendChild(rnode, e1node, &app)) && app, "Root::AppendChild(el1)");
        if (app) IUnknown_Release((IUnknown *)app);
        CHECK(SUCCEEDED(VT(rnode, XNodeV)->InsertBefore(rnode, e2node, e1node, &app)) && app, "Root::InsertBefore(el2, el1)");
        if (app) IUnknown_Release((IUnknown *)app);
        CHECK(SUCCEEDED(VT(e1node, XNodeV)->AppendChild(e1node, tnode, &app)) && app, "El1::AppendChild(text)");
        if (app) IUnknown_Release((IUnknown *)app);

        /* SplitText on tn ("HelloWorld" -> "Hello" + "World") */
        void *tn2 = NULL;
        CHECK(SUCCEEDED(VT(tn, XTextV)->SplitText(tn, 5, &tn2)) && tn2, "XmlText::SplitText(5)");
        if (tn2) IUnknown_Release((IUnknown *)tn2);

        /* SplitText on CDATA preserves DataSectionNode (4) and #cdata-section */
        if (cd) {
            void *cd_txt = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)cd, &IID_IXmlText_t, &cd_txt)) && cd_txt) {
                void *cd2 = NULL;
                CHECK(SUCCEEDED(VT(cd_txt, XTextV)->SplitText(cd_txt, 3, &cd2)) && cd2, "CData::SplitText(3)");
                if (cd2) {
                    void *cd2_n = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)cd2, &IID_IXmlNode_t, &cd2_n)) && cd2_n) {
                        INT32 nt = 0; HSTRING_ nn = NULL;
                        CHECK(SUCCEEDED(VT(cd2_n, XNodeV)->get_NodeType(cd2_n, &nt)) && nt == 4, "CData SplitText preserves NodeType==4 got %d", (int)nt);
                        CHECK(SUCCEEDED(VT(cd2_n, XNodeV)->get_NodeName(cd2_n, &nn)) && hstr_eq(nn, L"#cdata-section"), "CData SplitText preserves NodeName");
                        if (nn) pWindowsDeleteString(nn);
                        IUnknown_Release((IUnknown *)cd2_n);
                    }
                    IUnknown_Release((IUnknown *)cd2);
                }
                IUnknown_Release((IUnknown *)cd_txt);
            }
        }

        /* InsertBefore(x, x) is a no-op and does not detach/move x */
        {
            void *same = NULL;
            CHECK(SUCCEEDED(VT(rnode, XNodeV)->InsertBefore(rnode, e1node, e1node, &same)) && same, "InsertBefore(e1, e1) no-op");
            if (same) IUnknown_Release((IUnknown *)same);
        }

        /* DocNode::InsertBefore validates non-null refChild */
        {
            void *bad_ins = NULL;
            CHECK(VT(dnode, XNodeV)->InsertBefore(dnode, e2node, e1node, &bad_ins) == E_INVALIDARG && bad_ins == NULL, "Doc::InsertBefore rejects non-root refChild");
        }

        /* Siblings + get_ChildNodes + get_Attributes (NamedNodeMap) */
        void *nxt = NULL, *prv = NULL, *cn = NULL, *amap = NULL;
        CHECK(SUCCEEDED(VT(e2node, XNodeV)->get_NextSibling(e2node, &nxt)) && nxt != NULL, "get_NextSibling");
        CHECK(SUCCEEDED(VT(e1node, XNodeV)->get_PreviousSibling(e1node, &prv)) && prv != NULL, "get_PreviousSibling");
        if (nxt) IUnknown_Release((IUnknown *)nxt);
        if (prv) IUnknown_Release((IUnknown *)prv);

        UINT32 clen = 0;
        CHECK(SUCCEEDED(VT(rnode, XNodeV)->get_ChildNodes(rnode, &cn)) && cn && SUCCEEDED(VT(cn, XListV)->get_Length(cn, &clen)) && clen == 2, "get_ChildNodes len=%u", clen);
        if (cn) IUnknown_Release((IUnknown *)cn);

        UINT32 alen = 0;
        CHECK(SUCCEEDED(VT(rnode, XNodeV)->get_Attributes(rnode, &amap)) && amap && SUCCEEDED(VT(amap, XMapV)->get_Length(amap, &alen)) && alen == 1, "get_Attributes len=%u", alen);
        if (amap) IUnknown_Release((IUnknown *)amap);

        /* GetElementById + GetElementsByTagName + CloneNode + ImportNode + RemoveChild */
        void *byid = NULL, *elist = NULL, *cloned = NULL, *imp = NULL, *rem = NULL;
        HSTRING_ hr42 = mk_hstr(L"r42");
        CHECK(SUCCEEDED(VT(doc, XDocV)->GetElementById(doc, hr42, &byid)) && byid != NULL, "GetElementById('r42')");
        pWindowsDeleteString(hr42);
        if (byid) IUnknown_Release((IUnknown *)byid);

        UINT32 elcnt = 0;
        CHECK(SUCCEEDED(VT(root, XElemV)->GetElementsByTagName(root, hitem, &elist)) && elist && SUCCEEDED(VT(elist, XListV)->get_Length(elist, &elcnt)) && elcnt == 1, "Element::GetElementsByTagName");
        if (elist) IUnknown_Release((IUnknown *)elist);

        CHECK(SUCCEEDED(VT(rnode, XNodeV)->CloneNode(rnode, 1, &cloned)) && cloned != NULL, "CloneNode(deep)");
        CHECK(SUCCEEDED(VT(doc, XDocV)->ImportNode(doc, cloned, 1, &imp)) && imp != NULL, "ImportNode(deep)");
        if (cloned) IUnknown_Release((IUnknown *)cloned);
        if (imp) IUnknown_Release((IUnknown *)imp);

        CHECK(SUCCEEDED(VT(rnode, XNodeV)->RemoveChild(rnode, e2node, &rem)) && rem != NULL, "RemoveChild");
        if (rem) IUnknown_Release((IUnknown *)rem);

        /* Doc::AppendChild detaches element from prior parent; depth cap rejects > 64 nesting */
        {
            void *promoted = NULL, *par = NULL;
            CHECK(SUCCEEDED(VT(dnode, XNodeV)->AppendChild(dnode, e1node, &promoted)) && promoted, "Doc::AppendChild(e1) promotes child");
            if (promoted) IUnknown_Release((IUnknown *)promoted);
            CHECK(SUCCEEDED(VT(e1node, XNodeV)->get_ParentNode(e1node, &par)) && par == NULL, "Doc::AppendChild detached e1 from prior parent");
            if (par) IUnknown_Release((IUnknown *)par);
            UINT32 rlen = 99; void *rcn = NULL;
            CHECK(SUCCEEDED(VT(rnode, XNodeV)->get_ChildNodes(rnode, &rcn)) && rcn && SUCCEEDED(VT(rcn, XListV)->get_Length(rcn, &rlen)) && rlen == 0, "Prior parent child count==0 after Doc::AppendChild");
            if (rcn) IUnknown_Release((IUnknown *)rcn);

            /* Depth > 64 succeeds (no artificial nesting cap) while cyclic ancestor insert returns E_INVALIDARG */
            void *cur = NULL, *top = NULL, *topn = NULL;
            if (SUCCEEDED(VT(doc, XDocV)->CreateElement(doc, hitem, &top)) && top) {
                IUnknown_QueryInterface((IUnknown *)top, &IID_IXmlNode_t, &topn);
                cur = topn;
                if (cur) IUnknown_AddRef((IUnknown *)cur);
                int ok_depth = 1;
                for (int d = 0; d < 64 && cur; ++d) {
                    void *ch = NULL, *chn = NULL, *outn = NULL;
                    if (FAILED(VT(doc, XDocV)->CreateElement(doc, hitem, &ch)) || !ch) { ok_depth = 0; break; }
                    IUnknown_QueryInterface((IUnknown *)ch, &IID_IXmlNode_t, &chn);
                    IUnknown_Release((IUnknown *)ch);
                    HRESULT ahr = VT(cur, XNodeV)->AppendChild(cur, chn, &outn);
                    if (outn) IUnknown_Release((IUnknown *)outn);
                    IUnknown_Release((IUnknown *)cur);
                    cur = chn;
                    if (FAILED(ahr)) { ok_depth = 0; break; }
                }
                CHECK(ok_depth == 1, "XML DOM allows nesting up to depth 64");
                if (cur) {
                    void *extra = NULL, *extran = NULL, *outn = NULL;
                    if (SUCCEEDED(VT(doc, XDocV)->CreateElement(doc, hitem, &extra)) && extra) {
                        IUnknown_QueryInterface((IUnknown *)extra, &IID_IXmlNode_t, &extran);
                        IUnknown_Release((IUnknown *)extra);
                        HRESULT ohr = VT(cur, XNodeV)->AppendChild(cur, extran, &outn);
                        CHECK(ohr == S_OK && outn != NULL, "XML DOM allows depth > 64 hr=0x%lx", (unsigned long)ohr);
                        if (outn) IUnknown_Release((IUnknown *)outn);
                        if (extran) IUnknown_Release((IUnknown *)extran);
                    }
                    void *cyc_out = NULL;
                    HRESULT chr = VT(cur, XNodeV)->AppendChild(cur, topn, &cyc_out);
                    CHECK(chr == E_INVALIDARG && cyc_out == NULL, "XML DOM rejects cyclic ancestor insert hr=0x%lx", (unsigned long)chr);
                    if (cyc_out) IUnknown_Release((IUnknown *)cyc_out);
                    IUnknown_Release((IUnknown *)cur);
                }
                if (topn) IUnknown_Release((IUnknown *)topn);
                IUnknown_Release((IUnknown *)top);
            }
        }
    }

    if (dnode) IUnknown_Release((IUnknown *)dnode);
    if (rnode) IUnknown_Release((IUnknown *)rnode);
    if (e1node) IUnknown_Release((IUnknown *)e1node);
    if (e2node) IUnknown_Release((IUnknown *)e2node);
    if (tnode) IUnknown_Release((IUnknown *)tnode);
    if (root) IUnknown_Release((IUnknown *)root);
    if (el1) IUnknown_Release((IUnknown *)el1);
    if (el2) IUnknown_Release((IUnknown *)el2);
    if (frag) IUnknown_Release((IUnknown *)frag);
    if (tn) IUnknown_Release((IUnknown *)tn);
    if (cm) IUnknown_Release((IUnknown *)cm);
    if (pi) IUnknown_Release((IUnknown *)pi);
    if (at) IUnknown_Release((IUnknown *)at);
    if (er) IUnknown_Release((IUnknown *)er);
    if (cd) IUnknown_Release((IUnknown *)cd);
    if (doc) IUnknown_Release((IUnknown *)doc);
    IUnknown_Release(doc0);
    if (pvst) IUnknown_Release((IUnknown *)pvst);
    pWindowsDeleteString(hroot); pWindowsDeleteString(hitem); pWindowsDeleteString(hsub);
    pWindowsDeleteString(htxt); pWindowsDeleteString(hcom); pWindowsDeleteString(hcd);
    pWindowsDeleteString(hpi_t); pWindowsDeleteString(hpi_d); pWindowsDeleteString(hattr); pWindowsDeleteString(hent);
}

int main(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (!hcb) { printf("FAIL: combase.dll\n"); return 1; }
    pRoInitialize            = (HRESULT (WINAPI *)(int))GetProcAddress(hcb, "RoInitialize");
    pRoUninitialize          = (void (WINAPI *)(void))GetProcAddress(hcb, "RoUninitialize");
    pRoGetActivationFactory  = (HRESULT (WINAPI *)(HSTRING_, REFIID, void **))GetProcAddress(hcb, "RoGetActivationFactory");
    pRoActivateInstance      = (HRESULT (WINAPI *)(HSTRING_, IUnknown **))GetProcAddress(hcb, "RoActivateInstance");
    pWindowsCreateString     = (HRESULT (WINAPI *)(const WCHAR *, UINT32, HSTRING_ *))GetProcAddress(hcb, "WindowsCreateString");
    pWindowsDeleteString     = (HRESULT (WINAPI *)(HSTRING_))GetProcAddress(hcb, "WindowsDeleteString");
    pWindowsGetStringRawBuffer = (const WCHAR *(WINAPI *)(HSTRING_, UINT32 *))GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    CHECK(pRoInitialize && pRoGetActivationFactory && pRoActivateInstance && pWindowsCreateString && pWindowsDeleteString, "combase exports");
    if (!pRoInitialize) return 1;

    HRESULT hr = pRoInitialize(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr), "RoInitialize hr=0x%lx", (unsigned long)hr);

    test_coremessaging_deferral();
    test_windows_storage();
    test_buffer_memorybuffer();
    test_display_keycred_coretext_transcoder_onlineid();
    test_media_speech_appcap();
    test_pkgmgr_and_storage_folder();
    test_xml_dom_and_toast();

    pRoUninitialize();
    printf("test_p2_com_winrt_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_P2_COM_WINRT_1440 OK\n");
    return g_fail ? 1 : 0;
}
