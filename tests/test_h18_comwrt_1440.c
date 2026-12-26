/*
 * Hunt-18 Slice 5 P1 COM / OLE / WMI / WinRT / WebServices Regression Tests:
 *   - H18E-2  (src/ole32_moniker.cpp):     FileMoniker & ItemMoniker SelfPin + guest-staged strings
 *   - H18E-3  (all 7 allowlisted files):   No host .rodata IID_* pointers passed directly to guest COM
 *   - H18E-4  (src/ole32_ole.cpp):         Guest-staged stream names & write buffers (no host .rodata / heap)
 *   - H18E-12 (src/ole32_ole.cpp):         read_stream > 1 MiB (no silent 1 MiB truncation)
 *   - H18E-6  (src/com_runtime.cpp):       MonikerEnum::Next post-AppCall tt_poke + moniker ref rollback
 *   - H18E-12 (src/com_runtime.cpp):       CoCreateInstanceEx no artificial 0x100000 MULTI_QI cap
 *   - H18E-7  (src/windows_storage.cpp):   RasWithContentTypeObj tear-off SelfPin across forwarding AppCalls
 *   - H18E-12 (src/windows_storage.cpp):   ApplyProviderSettings > 1 MiB (no artificial 1 MiB cap)
 *   - H18E-7  (src/wmi.cpp):               SinkStub::{Indicate,SetStatus} SelfPin across forwarding AppCalls
 *   - H18E-11 (src/wmi.cpp):               ClassObject::CompareTo SEH COM interface ref leak
 *   - H18E-12 (src/wmi.cpp):               WritePropertyValue > 16 MiB & HiPerfEnum::RemoveObjects > 65536
 *   - H18E-9  (src/winrt_classes_ext.cpp): DeviceWatcher::worker_proc suspendable cond wait + only_exiter
 *   - H18E-4  (src/webservices_channel.cpp): dispatch_service_operation guest-heap frame/body buffers
 *   - H18E-12 (src/webservices_channel.cpp): HTTP recv headers > 256 KiB (no artificial 256 KiB cap)
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <initguid.h>
#include <webservices.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static LONG g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { InterlockedIncrement(&g_pass); } \
    else { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

#define H18_SEH_CODE 0xE0181440u
struct seh_ctx { DWORD code; };

#ifdef __x86_64__
extern int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_ctx *ctx = *(struct seh_ctx **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    ctx->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame32 {
    struct seh_frame32 *prev;
    void *handler;
    struct seh_ctx *ctx;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(
    EXCEPTION_RECORD *r, struct seh_frame32 *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->ctx->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_ctx *ctx)
{
    struct seh_frame32 f;
    volatile int caught = 0;
    f.handler = (void *)seh_call_handler;
    f.ctx = ctx;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.prev));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    if (setjmp(f.jb) == 0) {
        fn(arg);
    } else {
        caught = 1;
    }
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.prev) : "memory");
    return caught;
}
#endif

static int is_guest_addr(const void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p > 0x7FFEFFFFu) return 0;
#else
    if ((uintptr_t)p >= 0x0000800000000000ULL) return 0;
#endif
    memset(&mbi, 0, sizeof(mbi));
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return 0;
    return mbi.State == MEM_COMMIT;
}

/* =====================================================================
 * 1. H18E-2 & H18E-3: FileMoniker & ItemMoniker SelfPin + staged strings + guest IID
 * ===================================================================== */
typedef struct {
    IOleItemContainerVtbl *lpVtbl;
    LONG ref;
    int get_obj_called;
    int get_obj_item_guest;
    int get_obj_item_ok;
    int is_run_called;
    int is_run_item_guest;
    int is_run_item_ok;
} TestItemContainer;

static HRESULT WINAPI tic_QI(IOleItemContainer *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IParseDisplayName) ||
        IsEqualIID(riid, &IID_IOleContainer) || IsEqualIID(riid, &IID_IOleItemContainer)) {
        IOleItemContainer_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tic_AddRef(IOleItemContainer *iface)
{
    return (ULONG)InterlockedIncrement(&((TestItemContainer *)iface)->ref);
}
static ULONG WINAPI tic_Release(IOleItemContainer *iface)
{
    return (ULONG)InterlockedDecrement(&((TestItemContainer *)iface)->ref);
}
static HRESULT WINAPI tic_ParseDisplayName(IOleItemContainer *i, IBindCtx *b, LPOLESTR n, ULONG *e, IMoniker **m)
{ (void)i; (void)b; (void)n; (void)e; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI tic_EnumObjects(IOleItemContainer *i, DWORD f, IEnumUnknown **e)
{ (void)i; (void)f; (void)e; return E_NOTIMPL; }
static HRESULT WINAPI tic_LockContainer(IOleItemContainer *i, BOOL f)
{ (void)i; (void)f; return S_OK; }
static HRESULT WINAPI tic_GetObject(IOleItemContainer *iface, LPOLESTR item, DWORD spd, IBindCtx *bc, REFIID riid, void **ppv)
{
    TestItemContainer *self = (TestItemContainer *)iface;
    (void)spd; (void)bc; (void)riid;
    self->get_obj_called++;
    self->get_obj_item_guest = is_guest_addr(item);
    self->get_obj_item_ok = (item && wcscmp(item, L"TestItem18") == 0);
    *ppv = NULL;
    return MK_E_NOOBJECT;
}
static HRESULT WINAPI tic_GetObjectStorage(IOleItemContainer *i, LPOLESTR item, IBindCtx *bc, REFIID riid, void **ppv)
{ (void)i; (void)item; (void)bc; (void)riid; if (ppv) *ppv = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tic_IsRunning(IOleItemContainer *iface, LPOLESTR item)
{
    TestItemContainer *self = (TestItemContainer *)iface;
    self->is_run_called++;
    self->is_run_item_guest = is_guest_addr(item);
    self->is_run_item_ok = (item && wcscmp(item, L"TestItem18") == 0);
    return S_OK;
}
static IOleItemContainerVtbl g_tic_vtbl = {
    tic_QI, tic_AddRef, tic_Release, tic_ParseDisplayName, tic_EnumObjects,
    tic_LockContainer, tic_GetObject, tic_GetObjectStorage, tic_IsRunning
};

typedef struct {
    IMonikerVtbl *lpVtbl;
    LONG ref;
    IMoniker *victim;
    ULONG drop_rc;
    int iid_guest;
    TestItemContainer *cont;
} DropLeftMoniker;

static HRESULT WINAPI dlm_QI(IMoniker *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IPersist) ||
        IsEqualIID(riid, &IID_IPersistStream) || IsEqualIID(riid, &IID_IMoniker)) {
        IMoniker_AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dlm_AddRef(IMoniker *iface) { return (ULONG)InterlockedIncrement(&((DropLeftMoniker *)iface)->ref); }
static ULONG WINAPI dlm_Release(IMoniker *iface) { return (ULONG)InterlockedDecrement(&((DropLeftMoniker *)iface)->ref); }
static HRESULT WINAPI dlm_GetClassID(IMoniker *i, CLSID *c) { (void)i; memset(c, 0, sizeof(*c)); return S_OK; }
static HRESULT WINAPI dlm_IsDirty(IMoniker *i) { (void)i; return S_FALSE; }
static HRESULT WINAPI dlm_Load(IMoniker *i, IStream *s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI dlm_Save(IMoniker *i, IStream *s, BOOL d) { (void)i; (void)s; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI dlm_GetSizeMax(IMoniker *i, ULARGE_INTEGER *n) { (void)i; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dlm_BindToObject(IMoniker *iface, IBindCtx *bc, IMoniker *left, REFIID riid, void **ppv)
{
    DropLeftMoniker *self = (DropLeftMoniker *)iface;
    (void)bc; (void)left;
    self->iid_guest = is_guest_addr(riid);
    if (self->victim) {
        IMoniker *v = self->victim;
        self->victim = NULL;
        self->drop_rc = IMoniker_Release(v);
    }
    IOleItemContainer_AddRef((IOleItemContainer *)self->cont);
    *ppv = self->cont;
    return S_OK;
}
static HRESULT WINAPI dlm_BindToStorage(IMoniker *i, IBindCtx *b, IMoniker *l, REFIID r, void **p)
{ (void)i; (void)b; (void)l; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dlm_Reduce(IMoniker *i, IBindCtx *b, DWORD h, IMoniker **l, IMoniker **o)
{ (void)i; (void)b; (void)h; (void)l; if (o) *o = NULL; return MK_S_REDUCED_TO_SELF; }
static HRESULT WINAPI dlm_ComposeWith(IMoniker *i, IMoniker *r, BOOL g, IMoniker **o)
{ (void)i; (void)r; (void)g; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dlm_Enum(IMoniker *i, BOOL f, IEnumMoniker **e)
{ (void)i; (void)f; if (e) *e = NULL; return S_OK; }
static HRESULT WINAPI dlm_IsEqual(IMoniker *i, IMoniker *o) { (void)i; (void)o; return S_FALSE; }
static HRESULT WINAPI dlm_Hash(IMoniker *i, DWORD *h) { (void)i; *h = 1; return S_OK; }
static HRESULT WINAPI dlm_IsRunning(IMoniker *i, IBindCtx *b, IMoniker *l, IMoniker *n)
{ (void)i; (void)b; (void)l; (void)n; return S_OK; }
static HRESULT WINAPI dlm_GetTime(IMoniker *i, IBindCtx *b, IMoniker *l, FILETIME *t)
{ (void)i; (void)b; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI dlm_Inverse(IMoniker *i, IMoniker **o) { (void)i; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dlm_CommonPrefix(IMoniker *i, IMoniker *o, IMoniker **r) { (void)i; (void)o; if (r) *r = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dlm_RelativePath(IMoniker *i, IMoniker *o, IMoniker **r) { (void)i; (void)o; if (r) *r = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dlm_GetDisplayName(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR *o) { (void)i; (void)b; (void)l; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dlm_ParseDisplayName(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR d, ULONG *e, IMoniker **o)
{ (void)i; (void)b; (void)l; (void)d; (void)e; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dlm_IsSystemMoniker(IMoniker *i, DWORD *k) { (void)i; *k = MKSYS_NONE; return S_FALSE; }

static IMonikerVtbl g_dlm_vtbl = {
    dlm_QI, dlm_AddRef, dlm_Release, dlm_GetClassID, dlm_IsDirty, dlm_Load, dlm_Save, dlm_GetSizeMax,
    dlm_BindToObject, dlm_BindToStorage, dlm_Reduce, dlm_ComposeWith, dlm_Enum, dlm_IsEqual, dlm_Hash,
    dlm_IsRunning, dlm_GetTime, dlm_Inverse, dlm_CommonPrefix, dlm_RelativePath, dlm_GetDisplayName,
    dlm_ParseDisplayName, dlm_IsSystemMoniker
};

typedef struct {
    IBindCtxVtbl *lpVtbl;
    LONG ref;
    IMoniker *victim;
    ULONG drop_rc;
} DropBindCtx;

static HRESULT WINAPI dbc_QI(IBindCtx *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindCtx)) { IBindCtx_AddRef(i); *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dbc_AddRef(IBindCtx *i) { return (ULONG)InterlockedIncrement(&((DropBindCtx *)i)->ref); }
static ULONG WINAPI dbc_Release(IBindCtx *i) { return (ULONG)InterlockedDecrement(&((DropBindCtx *)i)->ref); }
static HRESULT WINAPI dbc_RegObjBound(IBindCtx *i, IUnknown *u) { (void)i; (void)u; return S_OK; }
static HRESULT WINAPI dbc_RevObjBound(IBindCtx *i, IUnknown *u) { (void)i; (void)u; return S_OK; }
static HRESULT WINAPI dbc_RelBound(IBindCtx *i) { (void)i; return S_OK; }
static HRESULT WINAPI dbc_SetOpts(IBindCtx *i, BIND_OPTS *o) { (void)i; (void)o; return S_OK; }
static HRESULT WINAPI dbc_GetOpts(IBindCtx *i, BIND_OPTS *o) { (void)i; (void)o; return S_OK; }
static HRESULT WINAPI dbc_GetROT(IBindCtx *iface, IRunningObjectTable **rot)
{
    DropBindCtx *self = (DropBindCtx *)iface;
    *rot = NULL;
    if (self->victim) {
        IMoniker *v = self->victim;
        self->victim = NULL;
        self->drop_rc = IMoniker_Release(v);
    }
    return E_FAIL;
}
static HRESULT WINAPI dbc_RegParam(IBindCtx *i, LPOLESTR k, IUnknown *u) { (void)i; (void)k; (void)u; return S_OK; }
static HRESULT WINAPI dbc_GetParam(IBindCtx *i, LPOLESTR k, IUnknown **u) { (void)i; (void)k; if (u) *u = NULL; return E_FAIL; }
static HRESULT WINAPI dbc_EnumParam(IBindCtx *i, IEnumString **e) { (void)i; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dbc_RevParam(IBindCtx *i, LPOLESTR k) { (void)i; (void)k; return S_OK; }
static IBindCtxVtbl g_dbc_vtbl = {
    dbc_QI, dbc_AddRef, dbc_Release, dbc_RegObjBound, dbc_RevObjBound, dbc_RelBound,
    dbc_SetOpts, dbc_GetOpts, dbc_GetROT, dbc_RegParam, dbc_GetParam, dbc_EnumParam, dbc_RevParam
};

static void test_h18e2_moniker(void)
{
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc, "H18E-2 CreateBindCtx");

    /* ItemMoniker::BindToObject: self-pin + guest-staged item string + guest IID */
    IMoniker *im = NULL;
    CHECK(CreateItemMoniker(L"!", L"TestItem18", &im) == S_OK && im, "H18E-2 CreateItemMoniker");
    TestItemContainer cont;
    memset(&cont, 0, sizeof(cont));
    cont.lpVtbl = &g_tic_vtbl;
    cont.ref = 1;
    DropLeftMoniker left;
    memset(&left, 0, sizeof(left));
    left.lpVtbl = &g_dlm_vtbl;
    left.ref = 1;
    left.victim = im;
    left.drop_rc = 999;
    left.cont = &cont;
    void *out = NULL;
    IMoniker_BindToObject(im, bc, (IMoniker *)&left, &IID_IUnknown, &out);
    CHECK(left.drop_rc >= 1 && left.drop_rc != 999, "H18E-2 ItemMoniker::BindToObject SelfPin (drop_rc=%lu)", (unsigned long)left.drop_rc);
    CHECK(left.iid_guest == 1, "H18E-3 ItemMoniker::container IID_IOleItemContainer guest-addressable");
    CHECK(cont.get_obj_called == 1 && cont.get_obj_item_guest == 1 && cont.get_obj_item_ok == 1,
          "H18E-2 ItemMoniker::BindToObject staged item (called=%d guest=%d ok=%d)",
          cont.get_obj_called, cont.get_obj_item_guest, cont.get_obj_item_ok);

    /* ItemMoniker::IsRunning: self-pin + guest-staged item string + guest IID */
    IMoniker *im2 = NULL;
    CHECK(CreateItemMoniker(L"!", L"TestItem18", &im2) == S_OK && im2, "H18E-2 CreateItemMoniker #2");
    memset(&cont, 0, sizeof(cont));
    cont.lpVtbl = &g_tic_vtbl;
    cont.ref = 1;
    left.victim = im2;
    left.drop_rc = 999;
    left.iid_guest = 0;
    HRESULT hr = IMoniker_IsRunning(im2, bc, (IMoniker *)&left, NULL);
    CHECK(hr == S_OK, "H18E-2 ItemMoniker::IsRunning hr=%#lx", (unsigned long)hr);
    CHECK(left.drop_rc >= 1 && left.drop_rc != 999, "H18E-2 ItemMoniker::IsRunning SelfPin (drop_rc=%lu)", (unsigned long)left.drop_rc);
    CHECK(left.iid_guest == 1, "H18E-3 ItemMoniker::IsRunning IID_IOleItemContainer guest-addressable");
    CHECK(cont.is_run_called == 1 && cont.is_run_item_guest == 1 && cont.is_run_item_ok == 1,
          "H18E-2 ItemMoniker::IsRunning staged item (called=%d guest=%d ok=%d)",
          cont.is_run_called, cont.is_run_item_guest, cont.is_run_item_ok);

    /* FileMoniker::BindToObject: self-pin across bc->GetRunningObjectTable */
    IMoniker *fm = NULL;
    CHECK(CreateFileMoniker(L"C:\\h18_nonexistent_test_file.xyz", &fm) == S_OK && fm, "H18E-2 CreateFileMoniker");
    DropBindCtx dbc;
    memset(&dbc, 0, sizeof(dbc));
    dbc.lpVtbl = &g_dbc_vtbl;
    dbc.ref = 1;
    dbc.victim = fm;
    dbc.drop_rc = 999;
    out = NULL;
    IMoniker_BindToObject(fm, (IBindCtx *)&dbc, NULL, &IID_IUnknown, &out);
    CHECK(dbc.drop_rc >= 1 && dbc.drop_rc != 999, "H18E-2 FileMoniker::BindToObject SelfPin (drop_rc=%lu)", (unsigned long)dbc.drop_rc);

    /* R1 #6: FileMoniker::BindToStorage probes bad REFIID without crashing */
    IMoniker *fm_bad = NULL;
    CHECK(CreateFileMoniker(L"C:\\h18_bad_iid.txt", &fm_bad) == S_OK && fm_bad, "H18E-2 CreateFileMoniker bad REFIID");
    if (fm_bad) {
        out = NULL;
        hr = IMoniker_BindToStorage(fm_bad, bc, NULL, (REFIID)(uintptr_t)0x1000, &out);
        CHECK(hr == E_INVALIDARG, "R1#6 FileMoniker::BindToStorage(bad REFIID) expected E_INVALIDARG got %#lx", (unsigned long)hr);
        IMoniker_Release(fm_bad);
    }

    /* R1 #6: CompositeMoniker::BindToObject self-pin across bc->GetRunningObjectTable */
    IMoniker *cm_a = NULL, *cm_b = NULL, *cm = NULL;
    if (CreateFileMoniker(L"C:\\h18_comp", &cm_a) == S_OK && CreateItemMoniker(L"!", L"Part", &cm_b) == S_OK) {
        if (CreateGenericComposite(cm_a, cm_b, &cm) == S_OK && cm) {
            memset(&dbc, 0, sizeof(dbc));
            dbc.lpVtbl = &g_dbc_vtbl;
            dbc.ref = 1;
            dbc.victim = cm;
            dbc.drop_rc = 999;
            out = NULL;
            IMoniker_BindToObject(cm, (IBindCtx *)&dbc, NULL, &IID_IUnknown, &out);
            CHECK(dbc.drop_rc >= 1 && dbc.drop_rc != 999,
                  "R1#6 CompositeMoniker::BindToObject SelfPin (drop_rc=%lu)", (unsigned long)dbc.drop_rc);
        }
        IMoniker_Release(cm_a);
        IMoniker_Release(cm_b);
    }

    IBindCtx_Release(bc);
}

/* =====================================================================
 * 2. H18E-3: Host .rodata IID_* globals passed to guest COM QueryInterface
 * ===================================================================== */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG ref;
    int qi_calls;
    int qi_guest_ok;
} ProbeQiUnk;

static HRESULT WINAPI pqi_QI(IUnknown *iface, REFIID riid, void **ppv)
{
    ProbeQiUnk *self = (ProbeQiUnk *)iface;
    self->qi_calls++;
    if (is_guest_addr(riid)) self->qi_guest_ok++;
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pqi_AddRef(IUnknown *i) { return (ULONG)InterlockedIncrement(&((ProbeQiUnk *)i)->ref); }
static ULONG WINAPI pqi_Release(IUnknown *i) { return (ULONG)InterlockedDecrement(&((ProbeQiUnk *)i)->ref); }
static IUnknownVtbl g_pqi_vtbl = { pqi_QI, pqi_AddRef, pqi_Release };

static const CLSID CLSID_UnsecuredApartment_t = { 0x49bd2028, 0x1523, 0x11d1, { 0xad, 0x79, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const IID IID_IWbemUnsecuredApartment_t = { 0x31739d04, 0x3471, 0x4cf4, { 0x9a, 0x7c, 0x57, 0xa4, 0x4a, 0xe7, 0x19, 0x56 } };
static const IID IID_IWbemObjectSink_t = { 0x7c857801, 0x7381, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const IID IID_IWbemClassObject_t = { 0xdc12a681, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const IID IID_IWbemObjectAccess_t = { 0x49353c9a, 0x516b, 0x11d1, { 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const CLSID CLSID_WbemLocator_t = { 0x4590f811, 0x1d3a, 0x11d0, { 0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const IID IID_IWbemLocator_t = { 0xdc12a687, 0x737f, 0x11cf, { 0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24 } };
static const CLSID CLSID_WbemRefresher_t = { 0xc71566f2, 0x561e, 0x11d1, { 0xad, 0x87, 0x00, 0xc0, 0x4f, 0xd8, 0xfd, 0xff } };
static const IID IID_IWbemRefresher_t = { 0x49353c99, 0x516b, 0x11d1, { 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };
static const IID IID_IWbemConfigureRefresher_t = { 0x49353c92, 0x516b, 0x11d1, { 0xae, 0xa6, 0x00, 0xc0, 0x4f, 0xb6, 0x88, 0x20 } };

typedef struct IUaVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateObjectStub)(void *, IUnknown *, IUnknown **);
    HRESULT (WINAPI *CreateSinkStub)(void *, void *, DWORD, LPCWSTR, void **);
} IUaVtbl;
typedef struct { IUaVtbl *lpVtbl; } IUa;

static void test_h18e3_rodata_iid(void)
{
    ProbeQiUnk u = { &g_pqi_vtbl, 1, 0, 0 };
    OleRun((IUnknown *)&u);
    OleIsRunning((LPOLEOBJECT)&u);
    OleSetContainedObject((IUnknown *)&u, TRUE);
    CHECK(u.qi_calls == 3 && u.qi_guest_ok == 3,
          "H18E-3 ole32_ole OleRun/OleIsRunning/OleSetContainedObject guest IID (%d/%d)", u.qi_guest_ok, u.qi_calls);

    u.qi_calls = 0; u.qi_guest_ok = 0;
    DWORD reg = 0;
    static const GUID dummy_clsid = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    RegisterActiveObject((IUnknown *)&u, &dummy_clsid, 0, &reg);
    CHECK(u.qi_calls == 1 && u.qi_guest_ok == 1,
          "H18E-3 com_runtime RegisterActiveObject guest IID (%d/%d)", u.qi_guest_ok, u.qi_calls);

    IUa *ua = NULL;
    if (CoCreateInstance(&CLSID_UnsecuredApartment_t, NULL, CLSCTX_LOCAL_SERVER, &IID_IWbemUnsecuredApartment_t, (void **)&ua) == S_OK && ua) {
        u.qi_calls = 0; u.qi_guest_ok = 0;
        IUnknown *stub = NULL;
        HRESULT hr = ua->lpVtbl->CreateObjectStub(ua, (IUnknown *)&u, &stub);
        if (stub) IUnknown_Release(stub);
        CHECK(hr == S_OK && u.qi_calls == 1 && u.qi_guest_ok == 1,
              "H18E-3 wmi CreateObjectStub guest IID (hr=%#lx %d/%d)", (unsigned long)hr, u.qi_guest_ok, u.qi_calls);
        ua->lpVtbl->Release(ua);
    } else {
        CHECK(0, "H18E-3 CoCreateInstance(CLSID_UnsecuredApartment) failed");
    }
}

/* =====================================================================
 * 3. H18E-4 & H18E-12: ole32_ole guest-staged stream names/buffers + >1 MiB read_stream
 * ===================================================================== */
typedef struct {
    IStreamVtbl *lpVtbl;
    LONG ref;
    const uint8_t *rd_buf;
    size_t rd_len;
    size_t pos;
    uint8_t *wr_buf;
    size_t wr_len;
    size_t wr_cap;
    int write_calls;
    int write_buf_guest;
    IMoniker *drop_victim;
    ULONG drop_rc;
} TestOleStream;

static HRESULT WINAPI tos_QI(IStream *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        IStream_AddRef(i); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tos_AddRef(IStream *i) { return (ULONG)InterlockedIncrement(&((TestOleStream *)i)->ref); }
static ULONG WINAPI tos_Release(IStream *i) { return (ULONG)InterlockedDecrement(&((TestOleStream *)i)->ref); }
static HRESULT WINAPI tos_Read(IStream *iface, void *pv, ULONG cb, ULONG *pcbRead)
{
    TestOleStream *s = (TestOleStream *)iface;
    size_t avail = s->pos < s->rd_len ? s->rd_len - s->pos : 0;
    ULONG take = (ULONG)(avail < cb ? avail : cb);
    if (take) memcpy(pv, s->rd_buf + s->pos, take);
    s->pos += take;
    if (pcbRead) *pcbRead = take;
    return take < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI tos_Write(IStream *iface, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    TestOleStream *s = (TestOleStream *)iface;
    s->write_calls++;
    if (cb == 0 || is_guest_addr(pv)) s->write_buf_guest++;
    if (s->drop_victim) {
        IMoniker *v = s->drop_victim;
        s->drop_victim = NULL;
        s->drop_rc = IMoniker_Release(v);
    }
    if (s->wr_buf && cb) {
        if (s->wr_len + cb <= s->wr_cap) {
            memcpy(s->wr_buf + s->wr_len, pv, cb);
            s->wr_len += cb;
        }
    }
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI tos_Seek(IStream *i, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *np)
{ (void)i; (void)d; (void)o; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI tos_SetSize(IStream *i, ULARGE_INTEGER s) { (void)i; (void)s; return S_OK; }
static HRESULT WINAPI tos_CopyTo(IStream *i, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w)
{ (void)i; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI tos_Commit(IStream *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI tos_Revert(IStream *i) { (void)i; return S_OK; }
static HRESULT WINAPI tos_Lock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI tos_Unlock(IStream *i, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)i; (void)o; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI tos_Stat(IStream *iface, STATSTG *ps, DWORD f)
{
    TestOleStream *s = (TestOleStream *)iface;
    (void)f;
    memset(ps, 0, sizeof(*ps));
    ps->cbSize.QuadPart = (ULONGLONG)s->rd_len;
    return S_OK;
}
static HRESULT WINAPI tos_Clone(IStream *i, IStream **p) { (void)i; if (p) *p = NULL; return E_NOTIMPL; }

static IStreamVtbl g_tos_vtbl = {
    tos_QI, tos_AddRef, tos_Release, tos_Read, tos_Write, tos_Seek, tos_SetSize,
    tos_CopyTo, tos_Commit, tos_Revert, tos_Lock, tos_Unlock, tos_Stat, tos_Clone
};

typedef struct {
    IStorageVtbl *lpVtbl;
    LONG ref;
    TestOleStream *stm;
    int name_calls;
    int name_guest_ok;
} TestOleStorage;

static HRESULT WINAPI tstg_QI(IStorage *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IStorage)) { IStorage_AddRef(i); *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tstg_AddRef(IStorage *i) { return (ULONG)InterlockedIncrement(&((TestOleStorage *)i)->ref); }
static ULONG WINAPI tstg_Release(IStorage *i) { return (ULONG)InterlockedDecrement(&((TestOleStorage *)i)->ref); }
static HRESULT WINAPI tstg_CreateStream(IStorage *iface, const OLECHAR *name, DWORD m, DWORD r1, DWORD r2, IStream **pp)
{
    TestOleStorage *s = (TestOleStorage *)iface;
    (void)m; (void)r1; (void)r2;
    s->name_calls++;
    if (is_guest_addr(name)) s->name_guest_ok++;
    s->stm->pos = 0;
    IStream_AddRef((IStream *)s->stm);
    *pp = (IStream *)s->stm;
    return S_OK;
}
static HRESULT WINAPI tstg_OpenStream(IStorage *iface, const OLECHAR *name, void *r1, DWORD m, DWORD r2, IStream **pp)
{
    TestOleStorage *s = (TestOleStorage *)iface;
    (void)r1; (void)m; (void)r2;
    s->name_calls++;
    if (is_guest_addr(name)) s->name_guest_ok++;
    s->stm->pos = 0;
    IStream_AddRef((IStream *)s->stm);
    *pp = (IStream *)s->stm;
    return S_OK;
}
static HRESULT WINAPI tstg_CreateStorage(IStorage *i, const OLECHAR *n, DWORD m, DWORD r1, DWORD r2, IStorage **p)
{ (void)i; (void)n; (void)m; (void)r1; (void)r2; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tstg_OpenStorage(IStorage *i, const OLECHAR *n, IStorage *pr, DWORD m, SNB e, DWORD r, IStorage **p)
{ (void)i; (void)n; (void)pr; (void)m; (void)e; (void)r; if (p) *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tstg_CopyTo(IStorage *i, DWORD c, const IID *g, SNB e, IStorage *d)
{ (void)i; (void)c; (void)g; (void)e; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI tstg_MoveElem(IStorage *i, const OLECHAR *n, IStorage *d, const OLECHAR *nn, DWORD f)
{ (void)i; (void)n; (void)d; (void)nn; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI tstg_Commit(IStorage *i, DWORD f) { (void)i; (void)f; return S_OK; }
static HRESULT WINAPI tstg_Revert(IStorage *i) { (void)i; return S_OK; }
static HRESULT WINAPI tstg_EnumElem(IStorage *i, DWORD r1, void *r2, DWORD r3, IEnumSTATSTG **e)
{ (void)i; (void)r1; (void)r2; (void)r3; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tstg_DestroyElem(IStorage *i, const OLECHAR *n) { (void)i; (void)n; return S_OK; }
static HRESULT WINAPI tstg_RenameElem(IStorage *i, const OLECHAR *o, const OLECHAR *n) { (void)i; (void)o; (void)n; return S_OK; }
static HRESULT WINAPI tstg_SetElemTimes(IStorage *i, const OLECHAR *n, const FILETIME *a, const FILETIME *b, const FILETIME *c)
{ (void)i; (void)n; (void)a; (void)b; (void)c; return S_OK; }
static HRESULT WINAPI tstg_SetClass(IStorage *i, REFCLSID c) { (void)i; (void)c; return S_OK; }
static HRESULT WINAPI tstg_SetStateBits(IStorage *i, DWORD s, DWORD m) { (void)i; (void)s; (void)m; return S_OK; }
static HRESULT WINAPI tstg_Stat(IStorage *i, STATSTG *ps, DWORD f) { (void)i; (void)f; memset(ps, 0, sizeof(*ps)); return S_OK; }

static IStorageVtbl g_tstg_vtbl = {
    tstg_QI, tstg_AddRef, tstg_Release, tstg_CreateStream, tstg_OpenStream, tstg_CreateStorage,
    tstg_OpenStorage, tstg_CopyTo, tstg_MoveElem, tstg_Commit, tstg_Revert, tstg_EnumElem,
    tstg_DestroyElem, tstg_RenameElem, tstg_SetElemTimes, tstg_SetClass, tstg_SetStateBits, tstg_Stat
};

static void wr32(uint8_t *p, DWORD v) { memcpy(p, &v, 4); }

static void test_h18e4_e12_ole32_ole(void)
{
    TestOleStream stm;
    memset(&stm, 0, sizeof(stm));
    stm.lpVtbl = &g_tos_vtbl;
    stm.ref = 1;
    TestOleStorage stg;
    memset(&stg, 0, sizeof(stg));
    stg.lpVtbl = &g_tstg_vtbl;
    stg.ref = 1;
    stg.stm = &stm;

    /* H18E-4: WriteFmtUserTypeStg + SetConvertStg pass guest-addressable names & write buffers */
    HRESULT hr = WriteFmtUserTypeStg((IStorage *)&stg, CF_TEXT, L"H18UserType");
    CHECK(hr == S_OK, "H18E-4 WriteFmtUserTypeStg hr=%#lx", (unsigned long)hr);
    hr = SetConvertStg((IStorage *)&stg, TRUE);
    CHECK(hr == S_OK, "H18E-4 SetConvertStg hr=%#lx", (unsigned long)hr);
    CHECK(stg.name_calls >= 3 && stg.name_guest_ok == stg.name_calls,
          "H18E-4 ole32_ole stream names guest-addressable (%d/%d)", stg.name_guest_ok, stg.name_calls);
    CHECK(stm.write_calls >= 2 && stm.write_buf_guest == stm.write_calls,
          "H18E-4 ole32_ole IStream::Write buffers guest-addressable (%d/%d)", stm.write_buf_guest, stm.write_calls);

    /* H18E-12: ReadFmtUserTypeStg on > 1 MiB CompObj stream (no silent 1 MiB truncation) */
    const DWORD ansi_len = 1100000u; /* > 1 MiB */
    const WCHAR *uni_ut = L"OVER_1MB_OK";
    const DWORD uni_chars = (DWORD)wcslen(uni_ut) + 1;
    size_t total = 28 + 4 + ansi_len + 8 + 4 + 4 + 4 + uni_chars * 2 + 8 + 4;
    uint8_t *blob = (uint8_t *)malloc(total);
    CHECK(blob != NULL, "H18E-12 malloc CompObj blob");
    if (blob) {
        size_t o = 0;
        wr32(blob + o, 0xFFFE0001u); o += 4;
        wr32(blob + o, 0x00000A03u); o += 4;
        wr32(blob + o, 0xFFFFFFFFu); o += 4;
        memset(blob + o, 0, 16); o += 16; /* CLSID */
        wr32(blob + o, ansi_len); o += 4;
        memset(blob + o, 'A', ansi_len - 1);
        blob[o + ansi_len - 1] = 0; o += ansi_len;
        wr32(blob + o, 0xFFFFFFFEu); o += 4;
        wr32(blob + o, CF_TEXT); o += 4;
        wr32(blob + o, 0); o += 4; /* ANSI ProgID */
        wr32(blob + o, 0x71B239F4u); o += 4; /* UNICODE_MARKER */
        wr32(blob + o, uni_chars); o += 4;
        memcpy(blob + o, uni_ut, uni_chars * 2); o += uni_chars * 2;
        wr32(blob + o, 0xFFFFFFFEu); o += 4;
        wr32(blob + o, CF_UNICODETEXT); o += 4;
        wr32(blob + o, 0); o += 4; /* Wide ProgID */
        stm.rd_buf = blob;
        stm.rd_len = o;
        stm.pos = 0;
        CLIPFORMAT cf = 0;
        LPOLESTR ut = NULL;
        hr = ReadFmtUserTypeStg((IStorage *)&stg, &cf, &ut);
        CHECK(hr == S_OK && cf == CF_UNICODETEXT && ut && wcscmp(ut, L"OVER_1MB_OK") == 0,
              "H18E-12 ReadFmtUserTypeStg >1 MiB (hr=%#lx cf=%u ut=%ls)", (unsigned long)hr, (unsigned)cf, ut ? ut : L"(null)");
        if (ut) CoTaskMemFree(ut);
        free(blob);
    }

    /* R1 #3: WriteFmtUserTypeStg + ReadFmtUserTypeStg round-trip > 64 KiB user_type (100000 WCHARs) */
    const size_t big_cch = 100000;
    WCHAR *big_ut = (WCHAR *)malloc((big_cch + 1) * sizeof(WCHAR));
    uint8_t *cap_buf = (uint8_t *)malloc(512 * 1024);
    CHECK(big_ut && cap_buf, "R1#3 malloc big CompObj buffers");
    if (big_ut && cap_buf) {
        for (size_t i = 0; i < big_cch; i++) big_ut[i] = (WCHAR)(L'A' + (i % 26));
        big_ut[0] = L'Q';
        big_ut[big_cch - 1] = L'Z';
        big_ut[big_cch] = 0;
        stm.wr_buf = cap_buf;
        stm.wr_len = 0;
        stm.wr_cap = 512 * 1024;
        hr = WriteFmtUserTypeStg((IStorage *)&stg, CF_UNICODETEXT, big_ut);
        CHECK(hr == S_OK && stm.wr_len > 200000, "R1#3 WriteFmtUserTypeStg(100K chars) hr=%#lx len=%lu",
              (unsigned long)hr, (unsigned long)stm.wr_len);
        stm.wr_buf = NULL;
        stm.rd_buf = cap_buf;
        stm.rd_len = stm.wr_len;
        stm.pos = 0;
        CLIPFORMAT cf2 = 0;
        LPOLESTR ut2 = NULL;
        hr = ReadFmtUserTypeStg((IStorage *)&stg, &cf2, &ut2);
        CHECK(hr == S_OK && cf2 == CF_UNICODETEXT && ut2 && wcslen(ut2) == big_cch &&
              ut2[0] == L'Q' && ut2[big_cch - 1] == L'Z',
              "R1#3 ReadFmtUserTypeStg(100K chars) round-trip hr=%#lx cf=%u len=%lu",
              (unsigned long)hr, (unsigned)cf2, ut2 ? (unsigned long)wcslen(ut2) : 0ul);
        if (ut2) CoTaskMemFree(ut2);
    }
    free(big_ut);
    free(cap_buf);

    /* R1 #6: FileMoniker::Save and ItemMoniker::Save SelfPin across IStream::Write */
    IMoniker *fm_s = NULL;
    if (CreateFileMoniker(L"C:\\h18_save_pin.txt", &fm_s) == S_OK && fm_s) {
        stm.drop_victim = fm_s;
        stm.drop_rc = 999;
        hr = IMoniker_Save(fm_s, (IStream *)&stm, FALSE);
        CHECK(hr == S_OK && stm.drop_rc >= 1 && stm.drop_rc != 999,
              "R1#6 FileMoniker::Save SelfPin (hr=%#lx drop_rc=%lu)", (unsigned long)hr, (unsigned long)stm.drop_rc);
    }
    IMoniker *im_s = NULL;
    if (CreateItemMoniker(L"!", L"SavePinItem", &im_s) == S_OK && im_s) {
        stm.drop_victim = im_s;
        stm.drop_rc = 999;
        hr = IMoniker_Save(im_s, (IStream *)&stm, FALSE);
        CHECK(hr == S_OK && stm.drop_rc >= 1 && stm.drop_rc != 999,
              "R1#6 ItemMoniker::Save SelfPin (hr=%#lx drop_rc=%lu)", (unsigned long)hr, (unsigned long)stm.drop_rc);
    }
}

/* =====================================================================
 * 4. H18E-6: MonikerEnum::Next post-AppCall tt_poke + moniker ref rollback
 * ===================================================================== */
typedef struct {
    IMonikerVtbl *lpVtbl;
    LONG ref;
    void *protect_page;
    int armed;
} TrapMoniker;

static HRESULT WINAPI tm_QI(IMoniker *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) ||
        IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &IID_IMoniker)) {
        IMoniker_AddRef(i); *p = i; return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI tm_AddRef(IMoniker *iface)
{
    TrapMoniker *s = (TrapMoniker *)iface;
    ULONG r = (ULONG)InterlockedIncrement(&s->ref);
    if (s->armed && s->protect_page) {
        DWORD old = 0;
        s->armed = 0;
        VirtualProtect(s->protect_page, 4096, PAGE_READONLY, &old);
    }
    return r;
}
static ULONG WINAPI tm_Release(IMoniker *iface) { return (ULONG)InterlockedDecrement(&((TrapMoniker *)iface)->ref); }
static HRESULT WINAPI tm_GetClassID(IMoniker *i, CLSID *c)
{
    static const GUID g = { 0x55443322, 0x1122, 0x3344, { 9, 8, 7, 6, 5, 4, 3, 2 } };
    (void)i; *c = g; return S_OK;
}
static HRESULT WINAPI tm_GetDisplayName(IMoniker *i, IBindCtx *b, IMoniker *l, LPOLESTR *o)
{
    (void)i; (void)b; (void)l;
    *o = (LPOLESTR)CoTaskMemAlloc(32);
    if (!*o) return E_OUTOFMEMORY;
    wcscpy(*o, L"H18TrapMk");
    return S_OK;
}
static IMonikerVtbl g_tm_vtbl = {
    tm_QI, tm_AddRef, tm_Release, tm_GetClassID, dlm_IsDirty, dlm_Load, dlm_Save, dlm_GetSizeMax,
    dlm_BindToObject, dlm_BindToStorage, dlm_Reduce, dlm_ComposeWith, dlm_Enum, dlm_IsEqual, dlm_Hash,
    dlm_IsRunning, dlm_GetTime, dlm_Inverse, dlm_CommonPrefix, dlm_RelativePath, tm_GetDisplayName,
    dlm_ParseDisplayName, dlm_IsSystemMoniker
};

static void test_h18e6_moniker_enum_next(void)
{
    IRunningObjectTable *rot = NULL;
    CHECK(GetRunningObjectTable(0, &rot) == S_OK && rot, "H18E-6 GetRunningObjectTable");
    if (!rot) return;

    TrapMoniker tm;
    memset(&tm, 0, sizeof(tm));
    tm.lpVtbl = &g_tm_vtbl;
    tm.ref = 1;
    ProbeQiUnk obj = { &g_pqi_vtbl, 1, 0, 0 };
    DWORD cookie = 0;
    HRESULT hr = IRunningObjectTable_Register(rot, 0, (IUnknown *)&obj, (IMoniker *)&tm, &cookie);
    CHECK(hr == S_OK && cookie != 0, "H18E-6 ROT::Register hr=%#lx", (unsigned long)hr);

    IEnumMoniker *em = NULL;
    hr = IRunningObjectTable_EnumRunning(rot, &em);
    CHECK(hr == S_OK && em, "H18E-6 ROT::EnumRunning hr=%#lx", (unsigned long)hr);
    if (em) {
        void *out_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        void *fet_pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(out_pg && fet_pg, "H18E-6 VirtualAlloc");
        if (out_pg && fet_pg) {
            /* Case A: out write-protected during m->AddRef() */
            LONG ref_before = tm.ref;
            tm.protect_page = out_pg;
            tm.armed = 1;
            hr = IEnumMoniker_Next(em, 1, (IMoniker **)out_pg, (ULONG *)fet_pg);
            CHECK(hr == E_POINTER, "H18E-6 Next(out RO mid-AddRef) expected E_POINTER got %#lx", (unsigned long)hr);
            CHECK(tm.ref == ref_before, "H18E-6 Next(out RO) rolled back moniker ref (%ld vs %ld)", (long)tm.ref, (long)ref_before);

            DWORD old = 0;
            VirtualProtect(out_pg, 4096, PAGE_READWRITE, &old);
            IEnumMoniker_Reset(em);

            /* Case B: fetched write-protected during m->AddRef() */
            ref_before = tm.ref;
            tm.protect_page = fet_pg;
            tm.armed = 1;
            hr = IEnumMoniker_Next(em, 1, (IMoniker **)out_pg, (ULONG *)fet_pg);
            CHECK(hr == E_POINTER, "H18E-6 Next(fetched RO mid-AddRef) expected E_POINTER got %#lx", (unsigned long)hr);
            CHECK(tm.ref == ref_before, "H18E-6 Next(fetched RO) rolled back moniker ref (%ld vs %ld)", (long)tm.ref, (long)ref_before);

            VirtualProtect(fet_pg, 4096, PAGE_READWRITE, &old);
            VirtualFree(out_pg, 0, MEM_RELEASE);
            VirtualFree(fet_pg, 0, MEM_RELEASE);
        }
        IEnumMoniker_Release(em);
    }
    if (cookie) IRunningObjectTable_Revoke(rot, cookie);
    IRunningObjectTable_Release(rot);
}

/* =====================================================================
 * 5. H18E-7: WMI SinkStub & WinRT RasWithContentTypeObj SelfPin
 * ===================================================================== */
typedef struct IWbemSinkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Indicate)(void *, LONG, void **);
    HRESULT (WINAPI *SetStatus)(void *, LONG, HRESULT, BSTR, void *);
} IWbemSinkVtbl;

typedef struct {
    IWbemSinkVtbl *lpVtbl;
    LONG ref;
    IUnknown *stub_victim;
    ULONG drop_rc;
    int inner_released_midcall;
} TrapSink;

static HRESULT WINAPI tsink_QI(void *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemObjectSink_t)) {
        InterlockedIncrement(&((TrapSink *)iface)->ref);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tsink_AddRef(void *iface) { return (ULONG)InterlockedIncrement(&((TrapSink *)iface)->ref); }
static ULONG WINAPI tsink_Release(void *iface) { return (ULONG)InterlockedDecrement(&((TrapSink *)iface)->ref); }
static HRESULT WINAPI tsink_Indicate(void *iface, LONG count, void **objs)
{
    TrapSink *s = (TrapSink *)iface;
    (void)count; (void)objs;
    LONG r_before = s->ref;
    if (s->stub_victim) {
        IUnknown *v = s->stub_victim;
        s->stub_victim = NULL;
        s->drop_rc = IUnknown_Release(v);
    }
    s->inner_released_midcall = (s->ref < r_before);
    return S_OK;
}
static HRESULT WINAPI tsink_SetStatus(void *iface, LONG flags, HRESULT hr, BSTR param, void *obj)
{
    TrapSink *s = (TrapSink *)iface;
    (void)flags; (void)hr; (void)param; (void)obj;
    LONG r_before = s->ref;
    if (s->stub_victim) {
        IUnknown *v = s->stub_victim;
        s->stub_victim = NULL;
        s->drop_rc = IUnknown_Release(v);
    }
    s->inner_released_midcall = (s->ref < r_before);
    return S_OK;
}
static IWbemSinkVtbl g_tsink_vtbl = { tsink_QI, tsink_AddRef, tsink_Release, tsink_Indicate, tsink_SetStatus };

/* Minimal WinRT IRandomAccessStream & Statics interfaces */
typedef void *HSTRING_t;
static const IID IID_IRas_t = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static const IID IID_IRasRefStatics_t = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98, 0x6f, 0xef, 0x3b, 0x1a, 0x07, 0xa9, 0x64 } };

typedef struct IRasVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Size)(void *, uint64_t *);
    HRESULT (WINAPI *put_Size)(void *, uint64_t);
    HRESULT (WINAPI *GetInputStreamAt)(void *, uint64_t, void **);
    HRESULT (WINAPI *GetOutputStreamAt)(void *, uint64_t, void **);
    HRESULT (WINAPI *get_Position)(void *, uint64_t *);
    HRESULT (WINAPI *Seek)(void *, uint64_t);
    HRESULT (WINAPI *CloneStream)(void *, void **);
    HRESULT (WINAPI *get_CanRead)(void *, uint8_t *);
    HRESULT (WINAPI *get_CanWrite)(void *, uint8_t *);
} IRasVtbl;

typedef struct {
    IRasVtbl *lpVtbl;
    LONG ref;
    IUnknown *wrapper_victim;
    ULONG drop_rc;
    int inner_released_midcall;
    int qi_calls;
    int qi_guest_ok;
} TrapRas;

static HRESULT WINAPI tras_QI(void *iface, REFIID riid, void **ppv)
{
    TrapRas *s = (TrapRas *)iface;
    s->qi_calls++;
    if (is_guest_addr(riid)) s->qi_guest_ok++;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IRas_t)) {
        InterlockedIncrement(&s->ref);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tras_AddRef(void *iface) { return (ULONG)InterlockedIncrement(&((TrapRas *)iface)->ref); }
static ULONG WINAPI tras_Release(void *iface) { return (ULONG)InterlockedDecrement(&((TrapRas *)iface)->ref); }
static HRESULT WINAPI tras_GetIids(void *i, ULONG *c, IID **g) { (void)i; *c = 0; *g = NULL; return S_OK; }
static HRESULT WINAPI tras_GetName(void *i, HSTRING_t *n) { (void)i; *n = NULL; return S_OK; }
static HRESULT WINAPI tras_GetTrust(void *i, int *l) { (void)i; *l = 0; return S_OK; }
static HRESULT WINAPI tras_get_Size(void *iface, uint64_t *v)
{
    TrapRas *s = (TrapRas *)iface;
    LONG r_before = s->ref;
    if (s->wrapper_victim) {
        IUnknown *w = s->wrapper_victim;
        s->wrapper_victim = NULL;
        s->drop_rc = IUnknown_Release(w);
    }
    s->inner_released_midcall = (s->ref < r_before);
    *v = 12345;
    return S_OK;
}
static HRESULT WINAPI tras_put_Size(void *i, uint64_t v) { (void)i; (void)v; return S_OK; }
static HRESULT WINAPI tras_GetIn(void *i, uint64_t p, void **o) { (void)i; (void)p; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tras_GetOut(void *i, uint64_t p, void **o) { (void)i; (void)p; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tras_get_Pos(void *i, uint64_t *v) { (void)i; *v = 0; return S_OK; }
static HRESULT WINAPI tras_Seek(void *i, uint64_t p) { (void)i; (void)p; return S_OK; }
static HRESULT WINAPI tras_Clone(void *i, void **o) { (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI tras_CanRead(void *i, uint8_t *v) { (void)i; *v = 1; return S_OK; }
static HRESULT WINAPI tras_CanWrite(void *i, uint8_t *v) { (void)i; *v = 0; return S_OK; }

static IRasVtbl g_tras_vtbl = {
    tras_QI, tras_AddRef, tras_Release, tras_GetIids, tras_GetName, tras_GetTrust,
    tras_get_Size, tras_put_Size, tras_GetIn, tras_GetOut, tras_get_Pos, tras_Seek,
    tras_Clone, tras_CanRead, tras_CanWrite
};

typedef struct IRasRefStaticsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *CreateFromFile)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromUri)(void *, void *, void **);
    HRESULT (WINAPI *CreateFromStream)(void *, void *, void **);
} IRasRefStaticsVtbl;
typedef struct { IRasRefStaticsVtbl *lpVtbl; } IRasRefStatics;

typedef struct IRasRefVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *OpenReadAsync)(void *, void **);
} IRasRefVtbl;
typedef struct { IRasRefVtbl *lpVtbl; } IRasRef;

typedef struct IAsyncOpVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *put_Completed)(void *, void *);
    HRESULT (WINAPI *get_Completed)(void *, void **);
    HRESULT (WINAPI *GetResults)(void *, void **);
} IAsyncOpVtbl;
typedef struct { IAsyncOpVtbl *lpVtbl; } IAsyncOp;

static void test_h18e7_wrappers(void)
{
    /* WMI SinkStub::Indicate & SetStatus SelfPin */
    IUa *ua = NULL;
    CHECK(CoCreateInstance(&CLSID_UnsecuredApartment_t, NULL, CLSCTX_LOCAL_SERVER, &IID_IWbemUnsecuredApartment_t, (void **)&ua) == S_OK && ua,
          "H18E-7 CoCreateInstance UnsecuredApartment");
    if (ua) {
        TrapSink sink;
        memset(&sink, 0, sizeof(sink));
        sink.lpVtbl = &g_tsink_vtbl;
        sink.ref = 1;
        IUnknown *stub_u = NULL;
        CHECK(ua->lpVtbl->CreateObjectStub(ua, (IUnknown *)&sink, &stub_u) == S_OK && stub_u, "H18E-7 CreateObjectStub");
        if (stub_u) {
            IWbemSinkVtbl **stub = NULL;
            CHECK(IUnknown_QueryInterface(stub_u, &IID_IWbemObjectSink_t, (void **)&stub) == S_OK && stub, "H18E-7 QI IWbemObjectSink");
            IUnknown_Release(stub_u); /* caller now holds exactly 1 ref (stub) */
            if (stub) {
                sink.stub_victim = (IUnknown *)stub;
                sink.drop_rc = 999;
                sink.inner_released_midcall = 1;
                HRESULT hr = (*stub)->Indicate(stub, 0, NULL);
                CHECK(hr == S_OK && sink.drop_rc >= 1 && sink.drop_rc != 999 && sink.inner_released_midcall == 0,
                      "H18E-7 SinkStub::Indicate SelfPin (hr=%#lx drop_rc=%lu mid_rel=%d)",
                      (unsigned long)hr, (unsigned long)sink.drop_rc, sink.inner_released_midcall);
            }
        }
        /* Same for SetStatus */
        stub_u = NULL;
        if (ua->lpVtbl->CreateObjectStub(ua, (IUnknown *)&sink, &stub_u) == S_OK && stub_u) {
            IWbemSinkVtbl **stub = NULL;
            if (IUnknown_QueryInterface(stub_u, &IID_IWbemObjectSink_t, (void **)&stub) == S_OK && stub) {
                IUnknown_Release(stub_u);
                sink.stub_victim = (IUnknown *)stub;
                sink.drop_rc = 999;
                sink.inner_released_midcall = 1;
                HRESULT hr = (*stub)->SetStatus(stub, 0, S_OK, NULL, NULL);
                CHECK(hr == S_OK && sink.drop_rc >= 1 && sink.drop_rc != 999 && sink.inner_released_midcall == 0,
                      "H18E-7 SinkStub::SetStatus SelfPin (hr=%#lx drop_rc=%lu mid_rel=%d)",
                      (unsigned long)hr, (unsigned long)sink.drop_rc, sink.inner_released_midcall);
            } else {
                IUnknown_Release(stub_u);
            }
        }
        ua->lpVtbl->Release(ua);
    }

    /* WinRT RasWithContentTypeObj::RasTearOff::get_Size SelfPin + H18E-3 guest IID */
    HMODULE combase = LoadLibraryA("combase.dll");
    typedef HRESULT (WINAPI *create_hstr_t)(const WCHAR *, UINT32, HSTRING_t *);
    typedef HRESULT (WINAPI *del_hstr_t)(HSTRING_t);
    typedef HRESULT (WINAPI *ro_get_af_t)(HSTRING_t, REFIID, void **);
    create_hstr_t fnCreateHstr = combase ? (create_hstr_t)(void *)GetProcAddress(combase, "WindowsCreateString") : NULL;
    del_hstr_t fnDelHstr = combase ? (del_hstr_t)(void *)GetProcAddress(combase, "WindowsDeleteString") : NULL;
    ro_get_af_t fnGetAF = combase ? (ro_get_af_t)(void *)GetProcAddress(combase, "RoGetActivationFactory") : NULL;
    CHECK(fnCreateHstr && fnDelHstr && fnGetAF, "H18E-7 combase WinRT exports");
    if (fnCreateHstr && fnDelHstr && fnGetAF) {
        const WCHAR *cn = L"Windows.Storage.Streams.RandomAccessStreamReference";
        HSTRING_t hcn = NULL;
        fnCreateHstr(cn, (UINT32)wcslen(cn), &hcn);
        IRasRefStatics *statics = NULL;
        HRESULT hr = fnGetAF(hcn, &IID_IRasRefStatics_t, (void **)&statics);
        fnDelHstr(hcn);
        CHECK(hr == S_OK && statics, "H18E-7 RoGetActivationFactory(RandomAccessStreamReference) hr=%#lx", (unsigned long)hr);
        if (statics) {
            TrapRas ras;
            memset(&ras, 0, sizeof(ras));
            ras.lpVtbl = &g_tras_vtbl;
            ras.ref = 1;
            IRasRef *ref = NULL;
            hr = statics->lpVtbl->CreateFromStream(statics, &ras, (void **)&ref);
            CHECK(hr == S_OK && ref, "H18E-7 CreateFromStream hr=%#lx", (unsigned long)hr);
            if (ref) {
                IAsyncOp *op = NULL;
                hr = ref->lpVtbl->OpenReadAsync(ref, (void **)&op);
                CHECK(hr == S_OK && op, "H18E-7 OpenReadAsync hr=%#lx", (unsigned long)hr);
                if (op) {
                    IUnknown *ras_ct = NULL;
                    hr = op->lpVtbl->GetResults(op, (void **)&ras_ct);
                    op->lpVtbl->Release(op);
                    op = NULL;
                    ref->lpVtbl->Release(ref);
                    ref = NULL;
                    CHECK(hr == S_OK && ras_ct, "H18E-7 GetResults hr=%#lx", (unsigned long)hr);
                    if (ras_ct) {
                        CHECK(ras.qi_calls >= 4 && ras.qi_guest_ok == ras.qi_calls,
                              "H18E-3 windows_storage CreateFromStream/RasWithContentTypeObj guest IID (%d/%d)",
                              ras.qi_guest_ok, ras.qi_calls);
                        IRasVtbl **ras_if = NULL;
                        hr = IUnknown_QueryInterface(ras_ct, &IID_IRas_t, (void **)&ras_if);
                        IUnknown_Release(ras_ct); /* caller holds sole ref via ras_if */
                        CHECK(hr == S_OK && ras_if, "H18E-7 QI IRandomAccessStream hr=%#lx", (unsigned long)hr);
                        if (ras_if) {
                            uint64_t sz = 0;
                            ras.wrapper_victim = (IUnknown *)ras_if;
                            ras.drop_rc = 999;
                            ras.inner_released_midcall = 1;
                            hr = (*ras_if)->get_Size(ras_if, &sz);
                            CHECK(hr == S_OK && sz == 12345 && ras.drop_rc >= 1 && ras.drop_rc != 999 && ras.inner_released_midcall == 0,
                                  "H18E-7 RasWithContentTypeObj::get_Size SelfPin (hr=%#lx drop_rc=%lu mid_rel=%d)",
                                  (unsigned long)hr, (unsigned long)ras.drop_rc, ras.inner_released_midcall);
                        }
                    }
                    if (op) op->lpVtbl->Release(op);
                }
                if (ref) ref->lpVtbl->Release(ref);
            }
            statics->lpVtbl->Release(statics);
        }
    }
}

/* =====================================================================
 * 6. H18E-11 & H18E-12: WMI CompareTo SEH ref leak + >16 MiB WritePropertyValue + >65536 HiPerfEnum
 *    + H18E-12 windows.storage ApplyProviderSettings >1 MiB
 * ===================================================================== */
typedef struct IWbemClassObjectVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetQualifierSet)(void *, void **);
    HRESULT (WINAPI *Get)(void *, LPCWSTR, LONG, VARIANT *, LONG *, LONG *);
    HRESULT (WINAPI *Put)(void *, LPCWSTR, LONG, VARIANT *, LONG);
    HRESULT (WINAPI *Delete)(void *, LPCWSTR);
    HRESULT (WINAPI *GetNames)(void *, LPCWSTR, LONG, VARIANT *, SAFEARRAY **);
    HRESULT (WINAPI *BeginEnumeration)(void *, LONG);
    HRESULT (WINAPI *Next)(void *, LONG, BSTR *, VARIANT *, LONG *, LONG *);
    HRESULT (WINAPI *EndEnumeration)(void *);
    HRESULT (WINAPI *GetPropertyQualifierSet)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *Clone)(void *, void **);
    HRESULT (WINAPI *GetObjectText)(void *, LONG, BSTR *);
    HRESULT (WINAPI *SpawnDerivedClass)(void *, LONG, void **);
    HRESULT (WINAPI *SpawnInstance)(void *, LONG, void **);
    HRESULT (WINAPI *CompareTo)(void *, LONG, void *);
} IWbemClassObjectVtbl_t;

typedef struct {
    IWbemClassObjectVtbl_t *lpVtbl;
    LONG ref;
    int qi_calls;
    int qi_guest_ok;
    int raise_in_compare;
    BSTR cls_name;
    IUnknown *sub_obj;
} TrapWbemObj;

static HRESULT WINAPI twbo_QI(void *iface, REFIID riid, void **ppv)
{
    TrapWbemObj *s = (TrapWbemObj *)iface;
    s->qi_calls++;
    if (is_guest_addr(riid)) s->qi_guest_ok++;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IWbemClassObject_t)) {
        InterlockedIncrement(&s->ref);
        *ppv = iface;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI twbo_AddRef(void *i) { return (ULONG)InterlockedIncrement(&((TrapWbemObj *)i)->ref); }
static ULONG WINAPI twbo_Release(void *i) { return (ULONG)InterlockedDecrement(&((TrapWbemObj *)i)->ref); }
static HRESULT WINAPI twbo_Stub1(void *i, void **a) { (void)i; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI twbo_Get(void *iface, LPCWSTR name, LONG fl, VARIANT *val, LONG *t, LONG *f)
{
    TrapWbemObj *s = (TrapWbemObj *)iface;
    (void)fl;
    if (t) *t = 0;
    if (f) *f = 0;
    VariantInit(val);
    if (name && _wcsicmp(name, L"__CLASS") == 0) {
        val->vt = VT_BSTR;
        val->bstrVal = SysAllocString(s->cls_name ? s->cls_name : L"H18TestClass");
        return S_OK;
    }
    if (name && _wcsicmp(name, L"__GENUS") == 0) {
        val->vt = VT_I4;
        val->lVal = 2; /* WBEM_GENUS_INSTANCE */
        return S_OK;
    }
    if (name && _wcsicmp(name, L"__PROPERTY_COUNT") == 0) {
        val->vt = VT_I4;
        val->lVal = 1;
        return S_OK;
    }
    if (name && _wcsicmp(name, L"Boom") == 0) {
        if (s->raise_in_compare) RaiseException(H18_SEH_CODE, 0, 0, NULL);
        val->vt = VT_BSTR;
        val->bstrVal = SysAllocString(L"ok");
        return S_OK;
    }
    return (HRESULT)0x80041002L; /* WBEM_E_NOT_FOUND */
}
static HRESULT WINAPI twbo_Put(void *i, LPCWSTR n, LONG fl, VARIANT *v, LONG t) { (void)i; (void)n; (void)fl; (void)v; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI twbo_Del(void *i, LPCWSTR n) { (void)i; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI twbo_GetNames(void *i, LPCWSTR q, LONG fl, VARIANT *v, SAFEARRAY **o) { (void)i; (void)q; (void)fl; (void)v; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI twbo_BeginEnum(void *i, LONG fl) { (void)i; (void)fl; return E_NOTIMPL; }
static HRESULT WINAPI twbo_Next(void *i, LONG fl, BSTR *n, VARIANT *v, LONG *t, LONG *f) { (void)i; (void)fl; (void)n; (void)v; (void)t; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI twbo_EndEnum(void *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI twbo_GetPropQual(void *i, LPCWSTR n, void **o) { (void)i; (void)n; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI twbo_Clone(void *i, void **o) { (void)i; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI twbo_GetText(void *i, LONG fl, BSTR *t) { (void)i; (void)fl; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI twbo_Spawn(void *i, LONG fl, void **o) { (void)i; (void)fl; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI twbo_CompareTo(void *iface, LONG fl, void *other)
{
    TrapWbemObj *s = (TrapWbemObj *)iface;
    (void)fl; (void)other;
    if (s->raise_in_compare) RaiseException(H18_SEH_CODE, 0, 0, NULL);
    return 0;
}

static IWbemClassObjectVtbl_t g_twbo_vtbl = {
    twbo_QI, twbo_AddRef, twbo_Release, twbo_Stub1, twbo_Get, twbo_Put, twbo_Del,
    twbo_GetNames, twbo_BeginEnum, twbo_Next, twbo_EndEnum, twbo_GetPropQual,
    twbo_Clone, twbo_GetText, twbo_Spawn, twbo_Spawn, twbo_CompareTo
};

typedef struct IWbemLocatorVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *ConnectServer)(void *, const BSTR, const BSTR, const BSTR, const BSTR, LONG, const BSTR, void *, void **);
} IWbemLocatorVtbl_t;

typedef struct IWbemServicesVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *OpenNamespace)(void *, const BSTR, LONG, void *, void **, void **);
    HRESULT (WINAPI *CancelAsyncCall)(void *, void *);
    HRESULT (WINAPI *QueryObjectSink)(void *, LONG, void **);
    HRESULT (WINAPI *GetObject)(void *, const BSTR, LONG, void *, void **, void **);
} IWbemServicesVtbl_t;

typedef struct IWbemObjectAccessVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    void *pad[24]; /* IWbemClassObject slots 3..26 */
    HRESULT (WINAPI *GetPropertyHandle)(void *, LPCWSTR, LONG *, LONG *);
    HRESULT (WINAPI *WritePropertyValue)(void *, LONG, LONG, const BYTE *);
} IWbemObjectAccessVtbl_t;

typedef struct IWbemHiPerfEnumVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddObjects)(void *, LONG, ULONG, LONG *, void **);
    HRESULT (WINAPI *RemoveObjects)(void *, LONG, ULONG, LONG *);
} IWbemHiPerfEnumVtbl_t;

typedef struct IWbemConfigureRefresherVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddObjectByPath)(void *, void *, LPCWSTR, LONG, void *, void **, LONG *);
    HRESULT (WINAPI *AddObjectByTemplate)(void *, void *, void *, LONG, void *, void **, LONG *);
    HRESULT (WINAPI *AddRefresher)(void *, void *, LONG, LONG *);
    HRESULT (WINAPI *Remove)(void *, LONG, LONG);
    HRESULT (WINAPI *AddEnum)(void *, void *, LPCWSTR, LONG, void *, void **, LONG *);
} IWbemConfigureRefresherVtbl_t;

struct cmp_seh_arg { IWbemClassObjectVtbl_t **obj; void *other; };
static void cmp_seh_fn(void *p)
{
    struct cmp_seh_arg *a = (struct cmp_seh_arg *)p;
    (*a->obj)->CompareTo(a->obj, 0, a->other);
}

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG ref;
    int raise_on_rel;
} TrapHiPerfObj;
static HRESULT WINAPI thpo_QI(IUnknown *i, REFIID r, void **p) { (void)r; IUnknown_AddRef(i); *p = i; return S_OK; }
static ULONG WINAPI thpo_AddRef(IUnknown *i) { return (ULONG)InterlockedIncrement(&((TrapHiPerfObj *)i)->ref); }
static ULONG WINAPI thpo_Release(IUnknown *i)
{
    TrapHiPerfObj *s = (TrapHiPerfObj *)i;
    ULONG r = (ULONG)InterlockedDecrement(&s->ref);
    if (s->raise_on_rel) {
        s->raise_on_rel = 0;
        RaiseException(H18_SEH_CODE, 0, 0, NULL);
    }
    return r;
}
static IUnknownVtbl g_thpo_vtbl = { thpo_QI, thpo_AddRef, thpo_Release };

struct rem_seh_arg { IWbemHiPerfEnumVtbl_t **hpe; LONG ids[2]; };
static void rem_seh_fn(void *p)
{
    struct rem_seh_arg *a = (struct rem_seh_arg *)p;
    (*a->hpe)->RemoveObjects(a->hpe, 0, 2, a->ids);
}

typedef struct IObjArrVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetCount)(void *, UINT *);
    HRESULT (WINAPI *GetAt)(void *, UINT, REFIID, void **);
} IObjArrVtbl;
typedef struct {
    IObjArrVtbl *lpVtbl;
    LONG ref;
    int get_at_calls;
    int get_at_iid_guest;
} TrapObjArr;
static HRESULT WINAPI toa_QI(void *i, REFIID r, void **p) { (void)r; InterlockedIncrement(&((TrapObjArr *)i)->ref); *p = i; return S_OK; }
static ULONG WINAPI toa_AddRef(void *i) { return (ULONG)InterlockedIncrement(&((TrapObjArr *)i)->ref); }
static ULONG WINAPI toa_Release(void *i) { return (ULONG)InterlockedDecrement(&((TrapObjArr *)i)->ref); }
static HRESULT WINAPI toa_GetCount(void *i, UINT *c) { (void)i; *c = 2; return S_OK; }
static HRESULT WINAPI toa_GetAt(void *iface, UINT idx, REFIID riid, void **ppv)
{
    TrapObjArr *s = (TrapObjArr *)iface;
    (void)idx;
    s->get_at_calls++;
    if (is_guest_addr(riid)) s->get_at_iid_guest++;
    *ppv = NULL;
    return E_NOINTERFACE;
}
static IObjArrVtbl g_toa_vtbl = { toa_QI, toa_AddRef, toa_Release, toa_GetCount, toa_GetAt };

static void test_h18e11_e12_wmi_and_storage(void)
{
    /* Connect to WMI to obtain a real ClassObject */
    IWbemLocatorVtbl_t **loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator_t, (void **)&loc);
    CHECK(hr == S_OK && loc, "H18E-11 CoCreateInstance WbemLocator hr=%#lx", (unsigned long)hr);
    if (loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        IWbemServicesVtbl_t **svc = NULL;
        hr = (*loc)->ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, (void **)&svc);
        SysFreeString(ns);
        CHECK(hr == S_OK && svc, "H18E-11 ConnectServer hr=%#lx", (unsigned long)hr);
        if (svc) {
            IWbemClassObjectVtbl_t **base = NULL;
            hr = (*svc)->GetObject(svc, NULL, 0, NULL, (void **)&base, NULL);
            CHECK(hr == S_OK && base, "H18E-11 GetObject(NULL) hr=%#lx", (unsigned long)hr);
            if (base) {
                /* Put __CLASS + Sub (VT_UNKNOWN) */
                VARIANT v;
                VariantInit(&v);
                v.vt = VT_BSTR;
                v.bstrVal = SysAllocString(L"H18TestClass");
                (*base)->Put(base, L"__CLASS", 0, &v, 0);
                VariantClear(&v);

                TrapWbemObj outerOther;
                memset(&outerOther, 0, sizeof(outerOther));
                outerOther.lpVtbl = &g_twbo_vtbl;
                outerOther.ref = 1;
                outerOther.cls_name = SysAllocString(L"H18TestClass");
                outerOther.raise_in_compare = 1;

                IWbemClassObjectVtbl_t **inst = NULL;
                hr = (*base)->SpawnInstance(base, 0, (void **)&inst);
                CHECK(hr == S_OK && inst, "H18E-11 SpawnInstance hr=%#lx", (unsigned long)hr);
                if (inst) {
                    VariantInit(&v);
                    v.vt = VT_BSTR;
                    v.bstrVal = SysAllocString(L"ok");
                    hr = (*inst)->Put(inst, L"Boom", 0, &v, 8 /* CIM_STRING */);
                    VariantClear(&v);
                    CHECK(hr == S_OK, "H18E-11 Put(Boom) hr=%#lx", (unsigned long)hr);

                    struct cmp_seh_arg ca = { inst, &outerOther };
                    struct seh_ctx sctx = { 0 };
                    int caught = seh_call(cmp_seh_fn, &ca, &sctx);
                    CHECK(caught == 1 && sctx.code == H18_SEH_CODE,
                          "H18E-11 CompareTo SEH unwind clean (caught=%d code=%#lx)", caught, (unsigned long)sctx.code);

                    /* H18E-12: WritePropertyValue > 16 MiB */
                    VariantInit(&v);
                    v.vt = VT_BSTR;
                    v.bstrVal = SysAllocString(L"x");
                    (*inst)->Put(inst, L"BigStr", 0, &v, 8 /* CIM_STRING */);
                    VariantClear(&v);
                    IWbemObjectAccessVtbl_t **acc = NULL;
                    hr = (*inst)->QueryInterface(inst, &IID_IWbemObjectAccess_t, (void **)&acc);
                    CHECK(hr == S_OK && acc, "H18E-12 QI IWbemObjectAccess hr=%#lx", (unsigned long)hr);
                    if (acc) {
                        LONG hprop = 0, ptype = 0;
                        hr = (*acc)->GetPropertyHandle(acc, L"BigStr", &ptype, &hprop);
                        CHECK(hr == S_OK, "H18E-12 GetPropertyHandle hr=%#lx", (unsigned long)hr);
                        if (hr == S_OK) {
                            LONG big_bytes = (17 * 1024 * 1024); /* > 16 MiB, even */
                            WCHAR *big = (WCHAR *)VirtualAlloc(NULL, (size_t)big_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
                            CHECK(big != NULL, "H18E-12 VirtualAlloc 17 MiB");
                            if (big) {
                                big[0] = L'Z';
                                big[1] = 0;
                                hr = (*acc)->WritePropertyValue(acc, hprop, big_bytes, (const BYTE *)big);
                                CHECK(hr == S_OK, "H18E-12 WritePropertyValue(17 MiB) expected S_OK got %#lx", (unsigned long)hr);
                                VirtualFree(big, 0, MEM_RELEASE);
                            }
                        }
                        (*acc)->Release(acc);
                    }
                    (*inst)->Release(inst);
                }
                SysFreeString(outerOther.cls_name);
                (*base)->Release(base);
            }

            /* H18E-12: IWbemHiPerfEnum::RemoveObjects with count = 70000 (> 65536) */
            IUnknown *ref = NULL;
            hr = CoCreateInstance(&CLSID_WbemRefresher_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemRefresher_t, (void **)&ref);
            CHECK(hr == S_OK && ref, "H18E-12 CoCreateInstance WbemRefresher hr=%#lx", (unsigned long)hr);
            if (ref) {
                IWbemConfigureRefresherVtbl_t **cfg = NULL;
                hr = IUnknown_QueryInterface(ref, &IID_IWbemConfigureRefresher_t, (void **)&cfg);
                CHECK(hr == S_OK && cfg, "H18E-12 QI IWbemConfigureRefresher hr=%#lx", (unsigned long)hr);
                if (cfg) {
                    IWbemHiPerfEnumVtbl_t **hpe = NULL;
                    LONG id_enum = 0;
                    hr = (*cfg)->AddEnum(cfg, svc, L"Win32_Processor", 0, NULL, (void **)&hpe, &id_enum);
                    CHECK(hr == S_OK && hpe, "H18E-12 ConfigureRefresher::AddEnum hr=%#lx", (unsigned long)hr);
                    if (hpe) {
                        LONG *ids = (LONG *)calloc(70000, sizeof(LONG));
                        CHECK(ids != NULL, "H18E-12 calloc 70000 ids");
                        if (ids) {
                            hr = (*hpe)->RemoveObjects(hpe, 0, 70000, ids);
                            CHECK(hr == S_OK, "H18E-12 HiPerfEnum::RemoveObjects(70000) expected S_OK got %#lx", (unsigned long)hr);
                            free(ids);
                        }
                        /* R1 #4: HiPerfEnum::AddObjects + RemoveObjects SEH drains remaining doomed boxes */
                        TrapHiPerfObj o1 = { &g_thpo_vtbl, 1, 0 };
                        TrapHiPerfObj o2 = { &g_thpo_vtbl, 1, 0 };
                        LONG add_ids[2] = { 901, 902 };
                        void *add_objs[2] = { &o1, &o2 };
                        hr = (*hpe)->AddObjects(hpe, 0, 2, add_ids, add_objs);
                        CHECK(hr == S_OK && o1.ref == 2 && o2.ref == 2,
                              "R1#4 HiPerfEnum::AddObjects(2) hr=%#lx refs=%ld,%ld", (unsigned long)hr, (long)o1.ref, (long)o2.ref);
                        if (hr == S_OK) {
                            o2.raise_on_rel = 1;
                            struct rem_seh_arg ra = { hpe, { 901, 902 } };
                            struct seh_ctx rctx = { 0 };
                            int rcaught = seh_call(rem_seh_fn, &ra, &rctx);
                            CHECK(rcaught == 1 && rctx.code == H18_SEH_CODE && o1.ref == 1 && o2.ref == 1,
                                  "R1#4 HiPerfEnum::RemoveObjects SEH drained remaining boxes (caught=%d refs=%ld,%ld)",
                                  rcaught, (long)o1.ref, (long)o2.ref);
                        }
                        (*hpe)->Release(hpe);
                    }
                    (*cfg)->Release(cfg);
                }
                IUnknown_Release(ref);
            }
            (*svc)->Release(svc);
        }
        (*loc)->Release(loc);
    }

    /* H18E-12: windows.storage.dll ApplyProviderSettings > 1 MiB */
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    typedef HRESULT (WINAPI *apply_ps_t)(const void *, DWORD);
    typedef HRESULT (WINAPI *gather_ps_t)(DWORD, void **, DWORD *);
    apply_ps_t fnApply = hws ? (apply_ps_t)(void *)GetProcAddress(hws, "ApplyProviderSettings") : NULL;
    gather_ps_t fnGather = hws ? (gather_ps_t)(void *)GetProcAddress(hws, "GatherProviderSettings") : NULL;
    CHECK(fnApply && fnGather, "H18E-12 windows.storage Apply/GatherProviderSettings");
    if (fnApply && fnGather) {
        const DWORD sz = 1500000u; /* > 1 MiB */
        BYTE *buf = (BYTE *)malloc(sz);
        CHECK(buf != NULL, "H18E-12 malloc 1.5 MiB");
        if (buf) {
            memset(buf, 0x5A, sz);
            buf[0] = 0x18;
            buf[sz - 1] = 0xE2;
            hr = fnApply(buf, sz);
            CHECK(hr == S_OK, "H18E-12 ApplyProviderSettings(1.5 MiB) expected S_OK got %#lx", (unsigned long)hr);
            void *out = NULL;
            DWORD out_sz = 0;
            if (hr == S_OK) {
                hr = fnGather(0, &out, &out_sz);
                CHECK(hr == S_OK && out && out_sz == sz && ((BYTE *)out)[0] == 0x18 && ((BYTE *)out)[sz - 1] == 0xE2,
                      "H18E-12 GatherProviderSettings round-trip (hr=%#lx sz=%lu)", (unsigned long)hr, (unsigned long)out_sz);
                if (out) CoTaskMemFree(out);
            }
            free(buf);
        }
    }

    /* R1 #5 & H18E-3: windows.storage CreateItemArrayFromObjectArray fallible TryBuf + guest IID */
    typedef HRESULT (WINAPI *cia_fn_t)(void *, REFIID, void **);
    cia_fn_t fnCia = hws ? (cia_fn_t)(void *)GetProcAddress(hws, "CreateItemArrayFromObjectArray") : NULL;
    CHECK(fnCia != NULL, "R1#5 CreateItemArrayFromObjectArray export");
    if (fnCia) {
        TrapObjArr oa = { &g_toa_vtbl, 1, 0, 0 };
        IUnknown *arr = NULL;
        hr = fnCia(&oa, &IID_IUnknown, (void **)&arr);
        CHECK(hr == S_OK && arr != NULL && oa.get_at_calls == 2 && oa.get_at_iid_guest == 2,
              "R1#5 CreateItemArrayFromObjectArray hr=%#lx get_at=%d/%d",
              (unsigned long)hr, oa.get_at_iid_guest, oa.get_at_calls);
        if (arr) IUnknown_Release(arr);
    }
}

/* =====================================================================
 * 7. H18E-9: DeviceWatcher::worker_proc suspendable cond wait
 * ===================================================================== */
static const IID IID_IDevInfoStatics_t = { 0xc17f100e, 0x3a46, 0x4a78, { 0x80, 0x13, 0x76, 0x9d, 0xc9, 0xb9, 0x73, 0x90 } };

typedef struct IDevHandlerVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Invoke)(void *, void *, void *);
} IDevHandlerVtbl;

typedef struct {
    IDevHandlerVtbl *lpVtbl;
    LONG ref;
    volatile DWORD worker_tid;
    HANDLE ev_done;
} DevEnumHandler;

static HRESULT WINAPI dh_QI(void *i, REFIID r, void **p)
{
    (void)r;
    InterlockedIncrement(&((DevEnumHandler *)i)->ref);
    *p = i;
    return S_OK;
}
static ULONG WINAPI dh_AddRef(void *i) { return (ULONG)InterlockedIncrement(&((DevEnumHandler *)i)->ref); }
static ULONG WINAPI dh_Release(void *i) { return (ULONG)InterlockedDecrement(&((DevEnumHandler *)i)->ref); }
static HRESULT WINAPI dh_Invoke(void *iface, void *sender, void *arg)
{
    DevEnumHandler *h = (DevEnumHandler *)iface;
    (void)sender; (void)arg;
    h->worker_tid = GetCurrentThreadId();
    SetEvent(h->ev_done);
    return S_OK;
}
static IDevHandlerVtbl g_dh_vtbl = { dh_QI, dh_AddRef, dh_Release, dh_Invoke };

typedef struct IDevWatcherVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *add_Added)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Added)(void *, int64_t);
    HRESULT (WINAPI *add_Updated)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Updated)(void *, int64_t);
    HRESULT (WINAPI *add_Removed)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Removed)(void *, int64_t);
    HRESULT (WINAPI *add_EnumerationCompleted)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_EnumerationCompleted)(void *, int64_t);
    HRESULT (WINAPI *add_Stopped)(void *, void *, int64_t *);
    HRESULT (WINAPI *remove_Stopped)(void *, int64_t);
    HRESULT (WINAPI *get_Status)(void *, int32_t *);
    HRESULT (WINAPI *Start)(void *);
    HRESULT (WINAPI *Stop)(void *);
} IDevWatcherVtbl;

typedef struct IDevInfoStaticsVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, HSTRING_t *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    void *pad[6];
    HRESULT (WINAPI *CreateWatcher)(void *, void **);
} IDevInfoStaticsVtbl;

struct dw_watchdog_arg {
    IDevWatcherVtbl **watcher;
    HANDLE ev_cancel;
    volatile LONG hung;
};
static DWORD WINAPI dw_watchdog(void *p)
{
    struct dw_watchdog_arg *a = (struct dw_watchdog_arg *)p;
    if (WaitForSingleObject(a->ev_cancel, 500) == WAIT_TIMEOUT) {
        InterlockedExchange(&a->hung, 1);
        (*a->watcher)->Stop(a->watcher);
    }
    return 0;
}

static void test_h18e9_device_watcher(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    typedef HRESULT (WINAPI *create_hstr_t)(const WCHAR *, UINT32, HSTRING_t *);
    typedef HRESULT (WINAPI *del_hstr_t)(HSTRING_t);
    typedef HRESULT (WINAPI *ro_get_af_t)(HSTRING_t, REFIID, void **);
    create_hstr_t fnCreateHstr = combase ? (create_hstr_t)(void *)GetProcAddress(combase, "WindowsCreateString") : NULL;
    del_hstr_t fnDelHstr = combase ? (del_hstr_t)(void *)GetProcAddress(combase, "WindowsDeleteString") : NULL;
    ro_get_af_t fnGetAF = combase ? (ro_get_af_t)(void *)GetProcAddress(combase, "RoGetActivationFactory") : NULL;
    if (!fnCreateHstr || !fnDelHstr || !fnGetAF) return;

    const WCHAR *cn = L"Windows.Devices.Enumeration.DeviceInformation";
    HSTRING_t hcn = NULL;
    fnCreateHstr(cn, (UINT32)wcslen(cn), &hcn);
    IDevInfoStaticsVtbl **st = NULL;
    HRESULT hr = fnGetAF(hcn, &IID_IDevInfoStatics_t, (void **)&st);
    fnDelHstr(hcn);
    CHECK(hr == S_OK && st, "H18E-9 RoGetActivationFactory(DeviceInformation) hr=%#lx", (unsigned long)hr);
    if (!st) return;

    IDevWatcherVtbl **w = NULL;
    hr = (*st)->CreateWatcher(st, (void **)&w);
    CHECK(hr == S_OK && w, "H18E-9 CreateWatcher hr=%#lx", (unsigned long)hr);
    if (w) {
        DevEnumHandler h;
        memset(&h, 0, sizeof(h));
        h.lpVtbl = &g_dh_vtbl;
        h.ref = 1;
        h.ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        int64_t tok = 0;
        hr = (*w)->add_EnumerationCompleted(w, &h, &tok);
        CHECK(hr == S_OK, "H18E-9 add_EnumerationCompleted hr=%#lx", (unsigned long)hr);
        hr = (*w)->Start(w);
        CHECK(hr == S_OK, "H18E-9 DeviceWatcher::Start hr=%#lx", (unsigned long)hr);
        DWORD wr = WaitForSingleObject(h.ev_done, 2000);
        CHECK(wr == WAIT_OBJECT_0 && h.worker_tid != 0, "H18E-9 EnumerationCompleted fired (wr=%lu tid=%lu)",
              (unsigned long)wr, (unsigned long)h.worker_tid);
        if (wr == WAIT_OBJECT_0 && h.worker_tid != 0) {
            Sleep(30); /* let worker_proc enter cond wait */
            HANDLE hth = OpenThread(THREAD_SUSPEND_RESUME, FALSE, h.worker_tid);
            CHECK(hth != NULL, "H18E-9 OpenThread(worker_tid=%lu)", (unsigned long)h.worker_tid);
            if (hth) {
                struct dw_watchdog_arg wa = { w, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
                HANDLE wth = CreateThread(NULL, 0, dw_watchdog, &wa, 0, NULL);
                DWORD sc = SuspendThread(hth);
                SetEvent(wa.ev_cancel);
                if (sc != (DWORD)-1) ResumeThread(hth);
                if (wth) { WaitForSingleObject(wth, 2000); CloseHandle(wth); }
                CloseHandle(wa.ev_cancel);
                CloseHandle(hth);
                CHECK(sc != (DWORD)-1 && wa.hung == 0,
                      "H18E-9 SuspendThread(DeviceWatcher worker) did not hang (sc=%lu hung=%ld)",
                      (unsigned long)sc, (long)wa.hung);
            }
        }
        (*w)->Stop(w);
        (*w)->Release(w);
        CloseHandle(h.ev_done);
    }
    (*st)->Release(st);
}

/* =====================================================================
 * 8. H18E-4 & H18E-12: webservices_channel guest-heap frame/body + >256 KiB HTTP headers
 * ===================================================================== */
typedef struct {
    WS_ENDPOINT_ADDRESS address;
    WS_CHANNEL_BINDING channelBinding;
    WS_CHANNEL_TYPE channelType;
    const WS_SECURITY_DESCRIPTION *securityDescription;
    const void *contract;
    void *authorizationCallback;
    const void *properties;
    ULONG propertyCount;
    WS_CHANNEL_PROPERTIES channelProperties;
} WS_SVC_ENDPOINT_T;
typedef struct { ULONG operationCount; WS_OPERATION_DESCRIPTION **operations; } WS_CONTRACT_DESC_T;
typedef struct { const WS_CONTRACT_DESC_T *contractDescription; void *defaultMessageHandlerCallback; const void *methodTable; } WS_SVC_CONTRACT_T;
typedef struct { INT32 a; } H18_REQ;
typedef struct { INT32 b; } H18_REP;
typedef struct { INT32 *a; INT32 *b; } H18_FRAME;
typedef HRESULT (WINAPI *H18_FN)(const WS_OPERATION_CONTEXT *, INT32, INT32 *, const WS_ASYNC_CONTEXT *, WS_ERROR *);

static volatile LONG g_ws_frame_guest = 0;
static volatile LONG g_ws_in_guest = 0;
static volatile LONG g_ws_out_guest = 0;

static HRESULT WINAPI h18_ws_stub(const WS_OPERATION_CONTEXT *ctx, void *frame, const void *cb, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    H18_FRAME *f = (H18_FRAME *)frame;
    InterlockedExchange(&g_ws_frame_guest, is_guest_addr(frame));
    InterlockedExchange(&g_ws_in_guest, is_guest_addr(f->a));
    InterlockedExchange(&g_ws_out_guest, is_guest_addr(f->b));
    return ((H18_FN)cb)(ctx, *f->a, f->b, ac, err);
}
static HRESULT WINAPI h18_ws_impl(const WS_OPERATION_CONTEXT *ctx, INT32 a, INT32 *b, const WS_ASYNC_CONTEXT *ac, WS_ERROR *err)
{
    (void)ctx; (void)ac; (void)err;
    *b = a + 100;
    return S_OK;
}

static USHORT pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(s, (struct sockaddr *)&a, sizeof(a));
    getsockname(s, (struct sockaddr *)&a, &al);
    USHORT p = ntohs(a.sin_port);
    closesocket(s);
    return p;
}

static DWORD WINAPI big_hdr_http_server(void *arg)
{
    SOCKET srv = (SOCKET)(INT_PTR)arg;
    SOCKET c = accept(srv, NULL, NULL);
    if (c == INVALID_SOCKET) return 0;
    char req[4096];
    int tot = 0;
    while (tot < (int)sizeof(req) - 1) {
        int n = recv(c, req + tot, (int)sizeof(req) - 1 - tot, 0);
        if (n <= 0) break;
        tot += n;
        req[tot] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    const char *soap =
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:a=\"http://www.w3.org/2005/08/addressing\">"
        "<s:Header><a:Action s:mustUnderstand=\"1\">urn:h18:EchoResp</a:Action></s:Header>"
        "<s:Body><H18Rep xmlns=\"urn:h18\"><b>777</b></H18Rep></s:Body></s:Envelope>";
    /* Send > 512 KiB of HTTP headers before the SOAP body (exercises O(N) incremental scan + TryBuf) */
    const size_t pad_len = 520 * 1024;
    size_t cap = pad_len + 1024;
    char *resp = (char *)malloc(cap);
    if (resp) {
        int off = snprintf(resp, cap,
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml; charset=utf-8\r\n"
            "Content-Length: %u\r\nConnection: close\r\nX-Pad: ",
            (unsigned)strlen(soap));
        memset(resp + off, 'P', pad_len);
        off += (int)pad_len;
        off += snprintf(resp + off, cap - (size_t)off, "\r\n\r\n%s", soap);
        int sent = 0;
        while (sent < off) {
            int n = send(c, resp + sent, off - sent, 0);
            if (n <= 0) break;
            sent += n;
        }
        free(resp);
    }
    shutdown(c, SD_SEND);
    while (recv(c, req, sizeof(req), 0) > 0) {}
    closesocket(c);
    return 0;
}

static void test_h18e4_e12_webservices(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);

    static WS_XML_STRING ns = WS_XML_STRING_VALUE("urn:h18");
    static WS_XML_STRING act_in = WS_XML_STRING_VALUE("urn:h18:Echo");
    static WS_XML_STRING act_out = WS_XML_STRING_VALUE("urn:h18:EchoResp");
    static WS_XML_STRING loc_req = WS_XML_STRING_VALUE("H18Req");
    static WS_XML_STRING loc_rep = WS_XML_STRING_VALUE("H18Rep");
    static WS_XML_STRING loc_a = WS_XML_STRING_VALUE("a");
    static WS_XML_STRING loc_b = WS_XML_STRING_VALUE("b");
    static WS_FIELD_DESCRIPTION fa = { WS_ELEMENT_FIELD_MAPPING, &loc_a, &ns, WS_INT32_TYPE, NULL, offsetof(H18_REQ, a) };
    static WS_FIELD_DESCRIPTION *fs_in[] = { &fa };
    static WS_STRUCT_DESCRIPTION sd_in = { sizeof(H18_REQ), TYPE_ALIGNMENT(H18_REQ), fs_in, 1, &loc_req, &ns };
    static WS_ELEMENT_DESCRIPTION ed_in = { &loc_req, &ns, WS_STRUCT_TYPE, &sd_in };
    static WS_FIELD_DESCRIPTION fb = { WS_ELEMENT_FIELD_MAPPING, &loc_b, &ns, WS_INT32_TYPE, NULL, offsetof(H18_REP, b) };
    static WS_FIELD_DESCRIPTION *fs_out[] = { &fb };
    static WS_STRUCT_DESCRIPTION sd_out = { sizeof(H18_REP), TYPE_ALIGNMENT(H18_REP), fs_out, 1, &loc_rep, &ns };
    static WS_ELEMENT_DESCRIPTION ed_out = { &loc_rep, &ns, WS_STRUCT_TYPE, &sd_out };
    static WS_MESSAGE_DESCRIPTION md_in = { &act_in, &ed_in };
    static WS_MESSAGE_DESCRIPTION md_out = { &act_out, &ed_out };
    static WS_PARAMETER_DESCRIPTION pd[] = {
        { WS_PARAMETER_TYPE_NORMAL, 0, 0xFFFF },
        { WS_PARAMETER_TYPE_NORMAL, 0xFFFF, 0 }
    };
    static WS_OPERATION_DESCRIPTION op = { 1, &md_in, &md_out, 0, 0, 2, pd, h18_ws_stub, WS_NON_RPC_LITERAL_OPERATION };
    static WS_OPERATION_DESCRIPTION *ops[] = { &op };
    static WS_CONTRACT_DESC_T cdesc = { 1, ops };
    static struct { H18_FN fn; } mtable = { h18_ws_impl };
    static WS_SVC_CONTRACT_T contract = { &cdesc, NULL, &mtable };

    HMODULE m = LoadLibraryA("webservices.dll");
    HRESULT (WINAPI *h_create)(const void **, USHORT, const void *, ULONG, void **, WS_ERROR *) =
        m ? (void *)GetProcAddress(m, "WsCreateServiceHost") : NULL;
    HRESULT (WINAPI *h_open)(void *, const WS_ASYNC_CONTEXT *, WS_ERROR *) =
        m ? (void *)GetProcAddress(m, "WsOpenServiceHost") : NULL;
    HRESULT (WINAPI *h_close)(void *, const WS_ASYNC_CONTEXT *, WS_ERROR *) =
        m ? (void *)GetProcAddress(m, "WsCloseServiceHost") : NULL;
    void (WINAPI *h_free)(void *) = m ? (void *)GetProcAddress(m, "WsFreeServiceHost") : NULL;

    CHECK(h_create && h_open && h_close && h_free, "H18E-4 webservices service host exports");
    if (h_create && h_open && h_close && h_free) {
        USHORT port = pick_free_port();
        WCHAR url[128];
        int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/h18", port);
        WS_SVC_ENDPOINT_T ep;
        memset(&ep, 0, sizeof(ep));
        ep.address.url.length = (ULONG)ulen;
        ep.address.url.chars = url;
        ep.channelBinding = WS_HTTP_CHANNEL_BINDING;
        ep.channelType = WS_CHANNEL_TYPE_REPLY;
        ep.contract = &contract;
        const void *eplist[1] = { &ep };
        void *host = NULL;
        CHECK(h_create(eplist, 1, NULL, 0, &host, NULL) == S_OK && host, "H18E-4 WsCreateServiceHost");
        CHECK(h_open(host, NULL, NULL) == S_OK, "H18E-4 WsOpenServiceHost");

        WS_SERVICE_PROXY *px = NULL;
        WS_HEAP *heap = NULL;
        WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
        CHECK(WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, &px, NULL) == S_OK,
              "H18E-4 WsCreateServiceProxy");
        CHECK(WsOpenServiceProxy(px, &ep.address, NULL, NULL) == S_OK, "H18E-4 WsOpenServiceProxy");

        INT32 in_v = 23, out_v = 0, *pout = &out_v;
        const void *args[2] = { &in_v, &pout };
        HRESULT hr = WsCall(px, &op, args, heap, NULL, 0, NULL, NULL);
        CHECK(hr == S_OK && out_v == 123, "H18E-4 WsCall hr=%#lx out=%d", (unsigned long)hr, out_v);
        CHECK(g_ws_frame_guest == 1 && g_ws_in_guest == 1 && g_ws_out_guest == 1,
              "H18E-4 dispatch_service_operation guest pointers (frame=%ld in=%ld out=%ld)",
              (long)g_ws_frame_guest, (long)g_ws_in_guest, (long)g_ws_out_guest);

        WsCloseServiceProxy(px, NULL, NULL);
        WsFreeServiceProxy(px);
        WsFreeHeap(heap);
        h_close(host, NULL, NULL);
        h_free(host);
    }

    /* H18E-12: HTTP response with > 256 KiB header block succeeds */
    SOCKET srv = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    int sal = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(srv, 4) == 0 &&
        getsockname(srv, (struct sockaddr *)&sa, &sal) == 0) {
        USHORT bport = ntohs(sa.sin_port);
        HANDLE sth = CreateThread(NULL, 0, big_hdr_http_server, (void *)(INT_PTR)srv, 0, NULL);
        WS_SERVICE_PROXY *px = NULL;
        WS_HEAP *heap = NULL;
        WsCreateHeap(65536, 0, NULL, 0, &heap, NULL);
        ULONG maxMsg = 512 * 1024;
        WS_CHANNEL_PROPERTY cp = { WS_CHANNEL_PROPERTY_MAX_BUFFERED_MESSAGE_SIZE, &maxMsg, sizeof(maxMsg) };
        if (WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, &cp, 1, &px, NULL) == S_OK) {
            WCHAR url[128];
            int ulen = swprintf(url, 128, L"http://127.0.0.1:%u/bighdr", bport);
            WS_ENDPOINT_ADDRESS epa = { { (ULONG)ulen, url }, NULL, NULL, NULL };
            if (WsOpenServiceProxy(px, &epa, NULL, NULL) == S_OK) {
                INT32 in_v = 1, out_v = 0, *pout = &out_v;
                const void *args[2] = { &in_v, &pout };
                HRESULT hr = WsCall(px, &op, args, heap, NULL, 0, NULL, NULL);
                CHECK(hr == S_OK && out_v == 777,
                      "H18E-12 HTTP recv >256 KiB headers expected S_OK+777 got hr=%#lx out=%d",
                      (unsigned long)hr, out_v);
                WsCloseServiceProxy(px, NULL, NULL);
            }
            WsFreeServiceProxy(px);
        }
        WsFreeHeap(heap);
        closesocket(srv);
        if (sth) { WaitForSingleObject(sth, 2000); CloseHandle(sth); }
    } else {
        closesocket(srv);
    }
    WSACleanup();
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    test_h18e2_moniker();
    test_h18e3_rodata_iid();
    test_h18e4_e12_ole32_ole();
    test_h18e7_wrappers();
    test_h18e11_e12_wmi_and_storage();
    test_h18e9_device_watcher();
    test_h18e4_e12_webservices();
    test_h18e6_moniker_enum_next();
    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H18_COMWRT_1440 OK (%ld checks)\n", (long)g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H18_COMWRT_1440 FAILED (%ld passed, %ld failed)\n", (long)g_pass, (long)g_fail);
    return 1;
}
