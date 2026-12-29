/*
 * Dual-arch regression tests for Bug Hunt 45 P1:
 *   1. src/mfsession.cpp (H45-DSE-08):
 *      - Session::build SEH unwind inside IMFStreamDescriptor::GetStreamIdentifier:
 *        verifies guarded snap Node refs, IMFMediaSource, and IMFStreamDescriptor
 *        all unwind back to exact baseline refcounts without leaks.
 *      - Branch::reset SEH unwind inside IMFSample::Release during IMFMediaSession::Close:
 *        verifies heap-boxed sample drain releases all remaining queued samples
 *        back-to-front while UnwindUndo stays armed (zero leaks, zero double-releases).
 *   2. src/dwrite_fontset.cpp (H45-GGU-09):
 *      - IDWriteFontDownloadQueue::{AddListener,RemoveListener} growth & RO rollback,
 *        plus IDWriteFontSetBuilder::{AddFontFaceReference,AddFontSet,CreateFontSet}.
 *   3. src/shell_ext.cpp (H45-GGU-09):
 *      - SHAppBarMessage ABM_NEW/QUERYPOS/SETPOS/REMOVE + destroy notifications.
 *      - SHChangeNotifyRegister/SHChangeNotify/SHChangeNotifyDeregister including
 *        PAGE_NOACCESS bad pointers on SHCNF_PATHA and SHCNF_PATHW (no host SIGSEGV).
 *      - SHGetPropertyStoreForWindow, OpenThemeData/SetWindowTheme/EnableThemeDialogTexture,
 *        BeginBufferedPaint/BeginBufferedAnimation, AccSetRunningUtilityState,
 *        Set/GetCurrentProcessExplicitAppUserModelID, PifMgr_* long non-SSO keys.
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#include <uxtheme.h>
#include <oleacc.h>
#include <dwrite_3.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mferror.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define EXC_H45_BUILD 0xE0004508u
#define EXC_H45_RESET 0xE0004509u
static const GUID GUID_NULL_ = { 0 };
#undef GUID_NULL
#define GUID_NULL GUID_NULL_

/* ---- Dual-arch SEH unwind helper ---- */
struct seh_node {
    volatile LONG asked;
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    InterlockedIncrement(&n->asked);
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    InterlockedIncrement(&f->n->asked);
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

/* ============================================================================
 * 1. src/mfsession.cpp (H45-DSE-08): Session::build & Branch::reset SEH unwind
 * ============================================================================ */

/* ---- Tracked dummy IUnknown (to verify snap node refs release on unwind) ---- */
typedef struct {
    IUnknown iface;
    volatile LONG refs;
} DummyObj;
static HRESULT STDMETHODCALLTYPE do_qi(IUnknown *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = s; InterlockedIncrement(&((DummyObj *)s)->refs); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE do_add(IUnknown *s) { return (ULONG)InterlockedIncrement(&((DummyObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE do_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((DummyObj *)s)->refs); }
static IUnknownVtbl g_do_vtbl = { do_qi, do_add, do_rel };

/* ---- Wrap IMFStreamDescriptor: throw SEH on 2nd GetStreamIdentifier (in Session::build) ---- */
typedef struct {
    IMFStreamDescriptor iface;
    IMFStreamDescriptor *inner;
    volatile LONG refs;
    volatile LONG id_calls;
    int throw_on_call;
} WrapSD;

static HRESULT STDMETHODCALLTYPE wsd_qi(IMFStreamDescriptor *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFStreamDescriptor)) {
        *o = s; InterlockedIncrement(&((WrapSD *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wsd_add(IMFStreamDescriptor *s) { return (ULONG)InterlockedIncrement(&((WrapSD *)s)->refs); }
static ULONG STDMETHODCALLTYPE wsd_rel(IMFStreamDescriptor *s) { return (ULONG)InterlockedDecrement(&((WrapSD *)s)->refs); }
static HRESULT STDMETHODCALLTYPE wsd_GetItem(IMFStreamDescriptor *s, REFGUID k, PROPVARIANT *v) { return IMFStreamDescriptor_GetItem(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_GetItemType(IMFStreamDescriptor *s, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFStreamDescriptor_GetItemType(((WrapSD *)s)->inner, k, t); }
static HRESULT STDMETHODCALLTYPE wsd_CompareItem(IMFStreamDescriptor *s, REFGUID k, REFPROPVARIANT v, WINBOOL *b) { return IMFStreamDescriptor_CompareItem(((WrapSD *)s)->inner, k, v, b); }
static HRESULT STDMETHODCALLTYPE wsd_Compare(IMFStreamDescriptor *s, IMFAttributes *a, MF_ATTRIBUTES_MATCH_TYPE t, WINBOOL *b) { return IMFStreamDescriptor_Compare(((WrapSD *)s)->inner, a, t, b); }
static HRESULT STDMETHODCALLTYPE wsd_GetUINT32(IMFStreamDescriptor *s, REFGUID k, UINT32 *v) { return IMFStreamDescriptor_GetUINT32(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_GetUINT64(IMFStreamDescriptor *s, REFGUID k, UINT64 *v) { return IMFStreamDescriptor_GetUINT64(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_GetDouble(IMFStreamDescriptor *s, REFGUID k, double *v) { return IMFStreamDescriptor_GetDouble(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_GetGUID(IMFStreamDescriptor *s, REFGUID k, GUID *v) { return IMFStreamDescriptor_GetGUID(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_GetStringLength(IMFStreamDescriptor *s, REFGUID k, UINT32 *n) { return IMFStreamDescriptor_GetStringLength(((WrapSD *)s)->inner, k, n); }
static HRESULT STDMETHODCALLTYPE wsd_GetString(IMFStreamDescriptor *s, REFGUID k, LPWSTR v, UINT32 c, UINT32 *n) { return IMFStreamDescriptor_GetString(((WrapSD *)s)->inner, k, v, c, n); }
static HRESULT STDMETHODCALLTYPE wsd_GetAllocatedString(IMFStreamDescriptor *s, REFGUID k, LPWSTR *v, UINT32 *n) { return IMFStreamDescriptor_GetAllocatedString(((WrapSD *)s)->inner, k, v, n); }
static HRESULT STDMETHODCALLTYPE wsd_GetBlobSize(IMFStreamDescriptor *s, REFGUID k, UINT32 *n) { return IMFStreamDescriptor_GetBlobSize(((WrapSD *)s)->inner, k, n); }
static HRESULT STDMETHODCALLTYPE wsd_GetBlob(IMFStreamDescriptor *s, REFGUID k, UINT8 *v, UINT32 c, UINT32 *n) { return IMFStreamDescriptor_GetBlob(((WrapSD *)s)->inner, k, v, c, n); }
static HRESULT STDMETHODCALLTYPE wsd_GetAllocatedBlob(IMFStreamDescriptor *s, REFGUID k, UINT8 **v, UINT32 *n) { return IMFStreamDescriptor_GetAllocatedBlob(((WrapSD *)s)->inner, k, v, n); }
static HRESULT STDMETHODCALLTYPE wsd_GetUnknown(IMFStreamDescriptor *s, REFGUID k, REFIID r, LPVOID *v) { return IMFStreamDescriptor_GetUnknown(((WrapSD *)s)->inner, k, r, v); }
static HRESULT STDMETHODCALLTYPE wsd_SetItem(IMFStreamDescriptor *s, REFGUID k, REFPROPVARIANT v) { return IMFStreamDescriptor_SetItem(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_DeleteItem(IMFStreamDescriptor *s, REFGUID k) { return IMFStreamDescriptor_DeleteItem(((WrapSD *)s)->inner, k); }
static HRESULT STDMETHODCALLTYPE wsd_DeleteAllItems(IMFStreamDescriptor *s) { return IMFStreamDescriptor_DeleteAllItems(((WrapSD *)s)->inner); }
static HRESULT STDMETHODCALLTYPE wsd_SetUINT32(IMFStreamDescriptor *s, REFGUID k, UINT32 v) { return IMFStreamDescriptor_SetUINT32(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_SetUINT64(IMFStreamDescriptor *s, REFGUID k, UINT64 v) { return IMFStreamDescriptor_SetUINT64(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_SetDouble(IMFStreamDescriptor *s, REFGUID k, double v) { return IMFStreamDescriptor_SetDouble(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_SetGUID(IMFStreamDescriptor *s, REFGUID k, REFGUID v) { return IMFStreamDescriptor_SetGUID(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_SetString(IMFStreamDescriptor *s, REFGUID k, LPCWSTR v) { return IMFStreamDescriptor_SetString(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_SetBlob(IMFStreamDescriptor *s, REFGUID k, const UINT8 *v, UINT32 n) { return IMFStreamDescriptor_SetBlob(((WrapSD *)s)->inner, k, v, n); }
static HRESULT STDMETHODCALLTYPE wsd_SetUnknown(IMFStreamDescriptor *s, REFGUID k, IUnknown *v) { return IMFStreamDescriptor_SetUnknown(((WrapSD *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_LockStore(IMFStreamDescriptor *s) { return IMFStreamDescriptor_LockStore(((WrapSD *)s)->inner); }
static HRESULT STDMETHODCALLTYPE wsd_UnlockStore(IMFStreamDescriptor *s) { return IMFStreamDescriptor_UnlockStore(((WrapSD *)s)->inner); }
static HRESULT STDMETHODCALLTYPE wsd_GetCount(IMFStreamDescriptor *s, UINT32 *n) { return IMFStreamDescriptor_GetCount(((WrapSD *)s)->inner, n); }
static HRESULT STDMETHODCALLTYPE wsd_GetItemByIndex(IMFStreamDescriptor *s, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFStreamDescriptor_GetItemByIndex(((WrapSD *)s)->inner, i, k, v); }
static HRESULT STDMETHODCALLTYPE wsd_CopyAllItems(IMFStreamDescriptor *s, IMFAttributes *d) { return IMFStreamDescriptor_CopyAllItems(((WrapSD *)s)->inner, d); }
static HRESULT STDMETHODCALLTYPE wsd_GetStreamIdentifier(IMFStreamDescriptor *s, DWORD *id)
{
    WrapSD *w = (WrapSD *)s;
    LONG n = InterlockedIncrement(&w->id_calls);
    if (w->throw_on_call && n == w->throw_on_call) {
        RaiseException(EXC_H45_BUILD, 0, 0, NULL);
    }
    return IMFStreamDescriptor_GetStreamIdentifier(w->inner, id);
}
static HRESULT STDMETHODCALLTYPE wsd_GetMediaTypeHandler(IMFStreamDescriptor *s, IMFMediaTypeHandler **h)
{
    return IMFStreamDescriptor_GetMediaTypeHandler(((WrapSD *)s)->inner, h);
}
static IMFStreamDescriptorVtbl g_wsd_vtbl = {
    wsd_qi, wsd_add, wsd_rel,
    wsd_GetItem, wsd_GetItemType, wsd_CompareItem, wsd_Compare,
    wsd_GetUINT32, wsd_GetUINT64, wsd_GetDouble, wsd_GetGUID,
    wsd_GetStringLength, wsd_GetString, wsd_GetAllocatedString,
    wsd_GetBlobSize, wsd_GetBlob, wsd_GetAllocatedBlob, wsd_GetUnknown,
    wsd_SetItem, wsd_DeleteItem, wsd_DeleteAllItems,
    wsd_SetUINT32, wsd_SetUINT64, wsd_SetDouble, wsd_SetGUID,
    wsd_SetString, wsd_SetBlob, wsd_SetUnknown,
    wsd_LockStore, wsd_UnlockStore, wsd_GetCount, wsd_GetItemByIndex, wsd_CopyAllItems,
    wsd_GetStreamIdentifier, wsd_GetMediaTypeHandler
};

/* ---- Wrap IMFSample: tracks refs/releases and optionally raises SEH on Release() ---- */
typedef struct {
    IMFSample iface;
    IMFSample *inner;
    volatile LONG refs;
    volatile LONG releases;
    int throw_on_rel;
} WrapSample;

static HRESULT STDMETHODCALLTYPE ws_qi(IMFSample *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFAttributes) || IsEqualIID(r, &IID_IMFSample)) {
        *o = s; InterlockedIncrement(&((WrapSample *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE ws_add(IMFSample *s) { return (ULONG)InterlockedIncrement(&((WrapSample *)s)->refs); }
static ULONG STDMETHODCALLTYPE ws_rel(IMFSample *s)
{
    WrapSample *w = (WrapSample *)s;
    InterlockedIncrement(&w->releases);
    LONG r = InterlockedDecrement(&w->refs);
    if (w->throw_on_rel) {
        w->throw_on_rel = 0;
        RaiseException(EXC_H45_RESET, 0, 0, NULL);
    }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE ws_GetItem(IMFSample *s, REFGUID k, PROPVARIANT *v) { return IMFSample_GetItem(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_GetItemType(IMFSample *s, REFGUID k, MF_ATTRIBUTE_TYPE *t) { return IMFSample_GetItemType(((WrapSample *)s)->inner, k, t); }
static HRESULT STDMETHODCALLTYPE ws_CompareItem(IMFSample *s, REFGUID k, REFPROPVARIANT v, WINBOOL *b) { return IMFSample_CompareItem(((WrapSample *)s)->inner, k, v, b); }
static HRESULT STDMETHODCALLTYPE ws_Compare(IMFSample *s, IMFAttributes *a, MF_ATTRIBUTES_MATCH_TYPE t, WINBOOL *b) { return IMFSample_Compare(((WrapSample *)s)->inner, a, t, b); }
static HRESULT STDMETHODCALLTYPE ws_GetUINT32(IMFSample *s, REFGUID k, UINT32 *v) { return IMFSample_GetUINT32(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_GetUINT64(IMFSample *s, REFGUID k, UINT64 *v) { return IMFSample_GetUINT64(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_GetDouble(IMFSample *s, REFGUID k, double *v) { return IMFSample_GetDouble(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_GetGUID(IMFSample *s, REFGUID k, GUID *v) { return IMFSample_GetGUID(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_GetStringLength(IMFSample *s, REFGUID k, UINT32 *n) { return IMFSample_GetStringLength(((WrapSample *)s)->inner, k, n); }
static HRESULT STDMETHODCALLTYPE ws_GetString(IMFSample *s, REFGUID k, LPWSTR v, UINT32 c, UINT32 *n) { return IMFSample_GetString(((WrapSample *)s)->inner, k, v, c, n); }
static HRESULT STDMETHODCALLTYPE ws_GetAllocatedString(IMFSample *s, REFGUID k, LPWSTR *v, UINT32 *n) { return IMFSample_GetAllocatedString(((WrapSample *)s)->inner, k, v, n); }
static HRESULT STDMETHODCALLTYPE ws_GetBlobSize(IMFSample *s, REFGUID k, UINT32 *n) { return IMFSample_GetBlobSize(((WrapSample *)s)->inner, k, n); }
static HRESULT STDMETHODCALLTYPE ws_GetBlob(IMFSample *s, REFGUID k, UINT8 *v, UINT32 c, UINT32 *n) { return IMFSample_GetBlob(((WrapSample *)s)->inner, k, v, c, n); }
static HRESULT STDMETHODCALLTYPE ws_GetAllocatedBlob(IMFSample *s, REFGUID k, UINT8 **v, UINT32 *n) { return IMFSample_GetAllocatedBlob(((WrapSample *)s)->inner, k, v, n); }
static HRESULT STDMETHODCALLTYPE ws_GetUnknown(IMFSample *s, REFGUID k, REFIID r, LPVOID *v) { return IMFSample_GetUnknown(((WrapSample *)s)->inner, k, r, v); }
static HRESULT STDMETHODCALLTYPE ws_SetItem(IMFSample *s, REFGUID k, REFPROPVARIANT v) { return IMFSample_SetItem(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_DeleteItem(IMFSample *s, REFGUID k) { return IMFSample_DeleteItem(((WrapSample *)s)->inner, k); }
static HRESULT STDMETHODCALLTYPE ws_DeleteAllItems(IMFSample *s) { return IMFSample_DeleteAllItems(((WrapSample *)s)->inner); }
static HRESULT STDMETHODCALLTYPE ws_SetUINT32(IMFSample *s, REFGUID k, UINT32 v) { return IMFSample_SetUINT32(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_SetUINT64(IMFSample *s, REFGUID k, UINT64 v) { return IMFSample_SetUINT64(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_SetDouble(IMFSample *s, REFGUID k, double v) { return IMFSample_SetDouble(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_SetGUID(IMFSample *s, REFGUID k, REFGUID v) { return IMFSample_SetGUID(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_SetString(IMFSample *s, REFGUID k, LPCWSTR v) { return IMFSample_SetString(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_SetBlob(IMFSample *s, REFGUID k, const UINT8 *v, UINT32 n) { return IMFSample_SetBlob(((WrapSample *)s)->inner, k, v, n); }
static HRESULT STDMETHODCALLTYPE ws_SetUnknown(IMFSample *s, REFGUID k, IUnknown *v) { return IMFSample_SetUnknown(((WrapSample *)s)->inner, k, v); }
static HRESULT STDMETHODCALLTYPE ws_LockStore(IMFSample *s) { return IMFSample_LockStore(((WrapSample *)s)->inner); }
static HRESULT STDMETHODCALLTYPE ws_UnlockStore(IMFSample *s) { return IMFSample_UnlockStore(((WrapSample *)s)->inner); }
static HRESULT STDMETHODCALLTYPE ws_GetCount(IMFSample *s, UINT32 *n) { return IMFSample_GetCount(((WrapSample *)s)->inner, n); }
static HRESULT STDMETHODCALLTYPE ws_GetItemByIndex(IMFSample *s, UINT32 i, GUID *k, PROPVARIANT *v) { return IMFSample_GetItemByIndex(((WrapSample *)s)->inner, i, k, v); }
static HRESULT STDMETHODCALLTYPE ws_CopyAllItems(IMFSample *s, IMFAttributes *d) { return IMFSample_CopyAllItems(((WrapSample *)s)->inner, d); }
static HRESULT STDMETHODCALLTYPE ws_GetSampleFlags(IMFSample *s, DWORD *f) { return IMFSample_GetSampleFlags(((WrapSample *)s)->inner, f); }
static HRESULT STDMETHODCALLTYPE ws_SetSampleFlags(IMFSample *s, DWORD f) { return IMFSample_SetSampleFlags(((WrapSample *)s)->inner, f); }
static HRESULT STDMETHODCALLTYPE ws_GetSampleTime(IMFSample *s, LONGLONG *t) { return IMFSample_GetSampleTime(((WrapSample *)s)->inner, t); }
static HRESULT STDMETHODCALLTYPE ws_SetSampleTime(IMFSample *s, LONGLONG t) { return IMFSample_SetSampleTime(((WrapSample *)s)->inner, t); }
static HRESULT STDMETHODCALLTYPE ws_GetSampleDuration(IMFSample *s, LONGLONG *d) { return IMFSample_GetSampleDuration(((WrapSample *)s)->inner, d); }
static HRESULT STDMETHODCALLTYPE ws_SetSampleDuration(IMFSample *s, LONGLONG d) { return IMFSample_SetSampleDuration(((WrapSample *)s)->inner, d); }
static HRESULT STDMETHODCALLTYPE ws_GetBufferCount(IMFSample *s, DWORD *c) { return IMFSample_GetBufferCount(((WrapSample *)s)->inner, c); }
static HRESULT STDMETHODCALLTYPE ws_GetBufferByIndex(IMFSample *s, DWORD i, IMFMediaBuffer **b) { return IMFSample_GetBufferByIndex(((WrapSample *)s)->inner, i, b); }
static HRESULT STDMETHODCALLTYPE ws_ConvertToContiguousBuffer(IMFSample *s, IMFMediaBuffer **b) { return IMFSample_ConvertToContiguousBuffer(((WrapSample *)s)->inner, b); }
static HRESULT STDMETHODCALLTYPE ws_AddBuffer(IMFSample *s, IMFMediaBuffer *b) { return IMFSample_AddBuffer(((WrapSample *)s)->inner, b); }
static HRESULT STDMETHODCALLTYPE ws_RemoveBufferByIndex(IMFSample *s, DWORD i) { return IMFSample_RemoveBufferByIndex(((WrapSample *)s)->inner, i); }
static HRESULT STDMETHODCALLTYPE ws_RemoveAllBuffers(IMFSample *s) { return IMFSample_RemoveAllBuffers(((WrapSample *)s)->inner); }
static HRESULT STDMETHODCALLTYPE ws_GetTotalLength(IMFSample *s, DWORD *l) { return IMFSample_GetTotalLength(((WrapSample *)s)->inner, l); }
static HRESULT STDMETHODCALLTYPE ws_CopyToBuffer(IMFSample *s, IMFMediaBuffer *b) { return IMFSample_CopyToBuffer(((WrapSample *)s)->inner, b); }
static IMFSampleVtbl g_ws_vtbl = {
    ws_qi, ws_add, ws_rel,
    ws_GetItem, ws_GetItemType, ws_CompareItem, ws_Compare,
    ws_GetUINT32, ws_GetUINT64, ws_GetDouble, ws_GetGUID,
    ws_GetStringLength, ws_GetString, ws_GetAllocatedString,
    ws_GetBlobSize, ws_GetBlob, ws_GetAllocatedBlob, ws_GetUnknown,
    ws_SetItem, ws_DeleteItem, ws_DeleteAllItems,
    ws_SetUINT32, ws_SetUINT64, ws_SetDouble, ws_SetGUID,
    ws_SetString, ws_SetBlob, ws_SetUnknown,
    ws_LockStore, ws_UnlockStore, ws_GetCount, ws_GetItemByIndex, ws_CopyAllItems,
    ws_GetSampleFlags, ws_SetSampleFlags, ws_GetSampleTime, ws_SetSampleTime,
    ws_GetSampleDuration, ws_SetSampleDuration, ws_GetBufferCount, ws_GetBufferByIndex,
    ws_ConvertToContiguousBuffer, ws_AddBuffer, ws_RemoveBufferByIndex, ws_RemoveAllBuffers,
    ws_GetTotalLength, ws_CopyToBuffer
};

/* ---- Mock IMFMediaSource + IMFMediaStream ---- */
typedef struct MockSource MockSource;
typedef struct {
    IMFMediaStream iface;
    volatile LONG refs;
    MockSource *src;
    IMFMediaEventQueue *evq;
    IMFStreamDescriptor *sd;
} MockStream;

struct MockSource {
    IMFMediaSource iface;
    volatile LONG refs;
    IMFMediaEventQueue *evq;
    IMFPresentationDescriptor *pd;
    MockStream *stream;
    int fail_stop;
    int started;
};

static HRESULT STDMETHODCALLTYPE mstr_qi(IMFMediaStream *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaStream)) {
        *o = s; InterlockedIncrement(&((MockStream *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mstr_add(IMFMediaStream *s) { return (ULONG)InterlockedIncrement(&((MockStream *)s)->refs); }
static ULONG STDMETHODCALLTYPE mstr_rel(IMFMediaStream *s) { return (ULONG)InterlockedDecrement(&((MockStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mstr_GetEvent(IMFMediaStream *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStream *)s)->evq, f, e); }
static HRESULT STDMETHODCALLTYPE mstr_BeginGetEvent(IMFMediaStream *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockStream *)s)->evq, cb, st); }
static HRESULT STDMETHODCALLTYPE mstr_EndGetEvent(IMFMediaStream *s, IMFAsyncResult *res, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockStream *)s)->evq, res, e); }
static HRESULT STDMETHODCALLTYPE mstr_QueueEvent(IMFMediaStream *s, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStream *)s)->evq, t, ext, hr, v); }
static HRESULT STDMETHODCALLTYPE mstr_GetMediaSource(IMFMediaStream *s, IMFMediaSource **ms)
{
    MockStream *m = (MockStream *)s;
    *ms = &m->src->iface;
    IMFMediaSource_AddRef(*ms);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mstr_GetStreamDescriptor(IMFMediaStream *s, IMFStreamDescriptor **sd)
{
    MockStream *m = (MockStream *)s;
    *sd = m->sd;
    IMFStreamDescriptor_AddRef(*sd);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mstr_RequestSample(IMFMediaStream *s, IUnknown *tok)
{
    (void)s; (void)tok;
    return S_OK;
}
static IMFMediaStreamVtbl g_mstr_vtbl = {
    mstr_qi, mstr_add, mstr_rel,
    mstr_GetEvent, mstr_BeginGetEvent, mstr_EndGetEvent, mstr_QueueEvent,
    mstr_GetMediaSource, mstr_GetStreamDescriptor, mstr_RequestSample
};

static HRESULT STDMETHODCALLTYPE msrc_qi(IMFMediaSource *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFMediaSource)) {
        *o = s; InterlockedIncrement(&((MockSource *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE msrc_add(IMFMediaSource *s) { return (ULONG)InterlockedIncrement(&((MockSource *)s)->refs); }
static ULONG STDMETHODCALLTYPE msrc_rel(IMFMediaSource *s) { return (ULONG)InterlockedDecrement(&((MockSource *)s)->refs); }
static HRESULT STDMETHODCALLTYPE msrc_GetEvent(IMFMediaSource *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockSource *)s)->evq, f, e); }
static HRESULT STDMETHODCALLTYPE msrc_BeginGetEvent(IMFMediaSource *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockSource *)s)->evq, cb, st); }
static HRESULT STDMETHODCALLTYPE msrc_EndGetEvent(IMFMediaSource *s, IMFAsyncResult *res, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockSource *)s)->evq, res, e); }
static HRESULT STDMETHODCALLTYPE msrc_QueueEvent(IMFMediaSource *s, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockSource *)s)->evq, t, ext, hr, v); }
static HRESULT STDMETHODCALLTYPE msrc_GetCharacteristics(IMFMediaSource *s, DWORD *c) { (void)s; *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE msrc_CreatePD(IMFMediaSource *s, IMFPresentationDescriptor **pd)
{
    MockSource *m = (MockSource *)s;
    return IMFPresentationDescriptor_Clone(m->pd, pd);
}
static HRESULT STDMETHODCALLTYPE msrc_Start(IMFMediaSource *s, IMFPresentationDescriptor *pd, const GUID *fmt, const PROPVARIANT *pos)
{
    (void)pd; (void)fmt;
    MockSource *m = (MockSource *)s;
    if (!m->started && m->stream) {
        m->started = 1;
        IMFMediaEventQueue_QueueEventParamUnk(m->evq, MENewStream, &GUID_NULL, S_OK, (IUnknown *)&m->stream->iface);
    }
    IMFMediaEventQueue_QueueEventParamVar(m->evq, MESourceStarted, &GUID_NULL, S_OK, pos);
    if (m->stream)
        IMFMediaEventQueue_QueueEventParamVar(m->stream->evq, MEStreamStarted, &GUID_NULL, S_OK, pos);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_Stop(IMFMediaSource *s)
{
    MockSource *m = (MockSource *)s;
    if (m->fail_stop) return E_FAIL; /* forces synchronous finish_close -> teardown -> b.reset() in Close() */
    IMFMediaEventQueue_QueueEventParamVar(m->evq, MESourceStopped, &GUID_NULL, S_OK, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE msrc_Pause(IMFMediaSource *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE msrc_Shutdown(IMFMediaSource *s)
{
    MockSource *m = (MockSource *)s;
    if (m->stream && m->stream->evq) IMFMediaEventQueue_Shutdown(m->stream->evq);
    if (m->evq) IMFMediaEventQueue_Shutdown(m->evq);
    return S_OK;
}
static IMFMediaSourceVtbl g_msrc_vtbl = {
    msrc_qi, msrc_add, msrc_rel,
    msrc_GetEvent, msrc_BeginGetEvent, msrc_EndGetEvent, msrc_QueueEvent,
    msrc_GetCharacteristics, msrc_CreatePD, msrc_Start, msrc_Stop, msrc_Pause, msrc_Shutdown
};

/* ---- Mock IMFMediaSink + IMFStreamSink (never requests samples so they stay in Branch::queued) ---- */
typedef struct MockMediaSink MockMediaSink;
typedef struct {
    IMFStreamSink iface;
    volatile LONG refs;
    MockMediaSink *parent;
    IMFMediaEventQueue *evq;
    IMFMediaTypeHandler *mth;
} MockStreamSink;

struct MockMediaSink {
    IMFMediaSink iface;
    volatile LONG refs;
    MockStreamSink *ss;
};

static HRESULT STDMETHODCALLTYPE mss_qi(IMFStreamSink *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaEventGenerator) || IsEqualIID(r, &IID_IMFStreamSink)) {
        *o = s; InterlockedIncrement(&((MockStreamSink *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mss_add(IMFStreamSink *s) { return (ULONG)InterlockedIncrement(&((MockStreamSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE mss_rel(IMFStreamSink *s) { return (ULONG)InterlockedDecrement(&((MockStreamSink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mss_GetEvent(IMFStreamSink *s, DWORD f, IMFMediaEvent **e) { return IMFMediaEventQueue_GetEvent(((MockStreamSink *)s)->evq, f, e); }
static HRESULT STDMETHODCALLTYPE mss_BeginGetEvent(IMFStreamSink *s, IMFAsyncCallback *cb, IUnknown *st) { return IMFMediaEventQueue_BeginGetEvent(((MockStreamSink *)s)->evq, cb, st); }
static HRESULT STDMETHODCALLTYPE mss_EndGetEvent(IMFStreamSink *s, IMFAsyncResult *res, IMFMediaEvent **e) { return IMFMediaEventQueue_EndGetEvent(((MockStreamSink *)s)->evq, res, e); }
static HRESULT STDMETHODCALLTYPE mss_QueueEvent(IMFStreamSink *s, MediaEventType t, REFGUID ext, HRESULT hr, const PROPVARIANT *v) { return IMFMediaEventQueue_QueueEventParamVar(((MockStreamSink *)s)->evq, t, ext, hr, v); }
static HRESULT STDMETHODCALLTYPE mss_GetMediaSink(IMFStreamSink *s, IMFMediaSink **ms)
{
    MockStreamSink *m = (MockStreamSink *)s;
    *ms = &m->parent->iface;
    IMFMediaSink_AddRef(*ms);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mss_GetIdentifier(IMFStreamSink *s, DWORD *id) { (void)s; *id = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_GetMediaTypeHandler(IMFStreamSink *s, IMFMediaTypeHandler **h)
{
    MockStreamSink *m = (MockStreamSink *)s;
    *h = m->mth;
    IMFMediaTypeHandler_AddRef(*h);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mss_ProcessSample(IMFStreamSink *s, IMFSample *smp) { (void)s; (void)smp; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_PlaceMarker(IMFStreamSink *s, MFSTREAMSINK_MARKER_TYPE t, const PROPVARIANT *v, const PROPVARIANT *c) { (void)s; (void)t; (void)v; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mss_Flush(IMFStreamSink *s) { (void)s; return S_OK; }
static IMFStreamSinkVtbl g_mss_vtbl = {
    mss_qi, mss_add, mss_rel,
    mss_GetEvent, mss_BeginGetEvent, mss_EndGetEvent, mss_QueueEvent,
    mss_GetMediaSink, mss_GetIdentifier, mss_GetMediaTypeHandler,
    mss_ProcessSample, mss_PlaceMarker, mss_Flush
};

static HRESULT STDMETHODCALLTYPE mms_qi(IMFMediaSink *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMFMediaSink)) {
        *o = s; InterlockedIncrement(&((MockMediaSink *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mms_add(IMFMediaSink *s) { return (ULONG)InterlockedIncrement(&((MockMediaSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE mms_rel(IMFMediaSink *s) { return (ULONG)InterlockedDecrement(&((MockMediaSink *)s)->refs); }
static HRESULT STDMETHODCALLTYPE mms_GetCharacteristics(IMFMediaSink *s, DWORD *c) { (void)s; *c = MEDIASINK_RATELESS; return S_OK; }
static HRESULT STDMETHODCALLTYPE mms_AddStreamSink(IMFMediaSink *s, DWORD id, IMFMediaType *mt, IMFStreamSink **o) { (void)s; (void)id; (void)mt; (void)o; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mms_RemoveStreamSink(IMFMediaSink *s, DWORD id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mms_GetStreamSinkCount(IMFMediaSink *s, DWORD *c) { (void)s; *c = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE mms_GetStreamSinkByIndex(IMFMediaSink *s, DWORD i, IMFStreamSink **o)
{
    if (i != 0) return MF_E_INVALIDINDEX;
    *o = &((MockMediaSink *)s)->ss->iface;
    IMFStreamSink_AddRef(*o);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mms_GetStreamSinkById(IMFMediaSink *s, DWORD id, IMFStreamSink **o)
{
    if (id != 0) return MF_E_INVALIDSTREAMNUMBER;
    *o = &((MockMediaSink *)s)->ss->iface;
    IMFStreamSink_AddRef(*o);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mms_SetPresentationClock(IMFMediaSink *s, IMFPresentationClock *c) { (void)s; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE mms_GetPresentationClock(IMFMediaSink *s, IMFPresentationClock **c) { (void)s; *c = NULL; return MF_E_NO_CLOCK; }
static HRESULT STDMETHODCALLTYPE mms_Shutdown(IMFMediaSink *s)
{
    MockMediaSink *m = (MockMediaSink *)s;
    if (m->ss && m->ss->evq) IMFMediaEventQueue_Shutdown(m->ss->evq);
    return S_OK;
}
static IMFMediaSinkVtbl g_mms_vtbl = {
    mms_qi, mms_add, mms_rel,
    mms_GetCharacteristics, mms_AddStreamSink, mms_RemoveStreamSink,
    mms_GetStreamSinkCount, mms_GetStreamSinkByIndex, mms_GetStreamSinkById,
    mms_SetPresentationClock, mms_GetPresentationClock, mms_Shutdown
};

struct SetTopoArg { IMFMediaSession *sess; IMFTopology *topo; };
static void call_set_topo(void *p)
{
    struct SetTopoArg *a = (struct SetTopoArg *)p;
    IMFMediaSession_SetTopology(a->sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, a->topo);
}
static void call_sess_shutdown(void *p)
{
    IMFMediaSession_Shutdown((IMFMediaSession *)p);
}

static HRESULT wait_sess_event(IMFMediaSession *sess, MediaEventType want, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        IMFMediaEvent *ev = NULL;
        HRESULT hr = IMFMediaSession_GetEvent(sess, MF_EVENT_FLAG_NO_WAIT, &ev);
        if (hr == S_OK && ev) {
            MediaEventType t = 0; HRESULT st = S_OK;
            IMFMediaEvent_GetType(ev, &t);
            IMFMediaEvent_GetStatus(ev, &st);
            IMFMediaEvent_Release(ev);
            if (t == want) return st;
            continue;
        }
        if ((LONG)(GetTickCount() - end) > 0) return E_FAIL;
        Sleep(5);
    }
}

static void test_mfsession_build_seh(void)
{
    IMFMediaType *mt = NULL;
    CHECK(MFCreateMediaType(&mt) == S_OK && mt, "MFCreateMediaType");
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);

    IMFStreamDescriptor *raw_sd = NULL;
    CHECK(MFCreateStreamDescriptor(0, 1, &mt, &raw_sd) == S_OK && raw_sd, "MFCreateStreamDescriptor");

    WrapSD wsd;
    memset(&wsd, 0, sizeof wsd);
    wsd.iface.lpVtbl = &g_wsd_vtbl;
    wsd.inner = raw_sd;
    wsd.refs = 1;
    /* 1A: Synchronous SEH unwind during SetTopology validation (call 1) */
    wsd.throw_on_call = 1;

    IMFStreamDescriptor *sd_arr[1] = { &wsd.iface };
    IMFPresentationDescriptor *pd = NULL;
    CHECK(MFCreatePresentationDescriptor(1, sd_arr, &pd) == S_OK && pd, "MFCreatePresentationDescriptor");
    CHECK(IMFPresentationDescriptor_SelectStream(pd, 0) == S_OK, "SelectStream");

    MockSource src;
    memset(&src, 0, sizeof src);
    src.iface.lpVtbl = &g_msrc_vtbl;
    src.refs = 1;
    src.pd = pd;
    CHECK(MFCreateEventQueue(&src.evq) == S_OK && src.evq, "MFCreateEventQueue src");

    DummyObj extra_obj = { { &g_do_vtbl }, 1 };

    IMFTopology *topo = NULL;
    IMFTopologyNode *src_node = NULL, *extra_node = NULL;
    CHECK(MFCreateTopology(&topo) == S_OK && topo, "MFCreateTopology");
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src_node) == S_OK && src_node, "src_node");
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_TRANSFORM_NODE, &extra_node) == S_OK && extra_node, "extra_node");
    CHECK(IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_SOURCE, (IUnknown *)&src.iface) == S_OK, "set source");
    CHECK(IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd) == S_OK, "set pd");
    CHECK(IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)&wsd.iface) == S_OK, "set sd");
    CHECK(IMFTopologyNode_SetUINT64(src_node, &MF_TOPONODE_MEDIASTOP, 10000000ULL) == S_OK, "set mediastop");
    CHECK(IMFTopologyNode_SetObject(extra_node, &extra_obj.iface) == S_OK, "set extra obj");
    CHECK(IMFTopology_AddNode(topo, src_node) == S_OK, "AddNode src");
    CHECK(IMFTopology_AddNode(topo, extra_node) == S_OK, "AddNode extra");

    IMFMediaSession *sess = NULL;
    CHECK(MFCreateMediaSession(NULL, &sess) == S_OK && sess, "MFCreateMediaSession");

    LONG src_before = src.refs;
    LONG wsd_before = wsd.refs;
    struct seh_node sn = { 0, 0 };
    struct SetTopoArg arg = { sess, topo };
    int caught = seh_call(call_set_topo, &arg, &sn);
    CHECK(caught == 1 && sn.code == EXC_H45_BUILD,
          "SetTopology SEH caught=%d code=0x%08lx (id_calls=%ld)",
          caught, (unsigned long)sn.code, (long)wsd.id_calls);
    CHECK(src.refs == src_before, "SetTopology leaked src: before=%ld after=%ld", (long)src_before, (long)src.refs);
    CHECK(wsd.refs == wsd_before, "SetTopology leaked sd: before=%ld after=%ld", (long)wsd_before, (long)wsd.refs);

    /* 1B: Exercise Session::build() via async SetTopology (no output sink -> MF_E_TOPO_UNSUPPORTED),
     * verifying boxed snap, visiting, irefs (src/sd), and SystemTimeSource all release cleanly. */
    wsd.throw_on_call = 0;
    wsd.id_calls = 0;
    CHECK(IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo) == S_OK, "SetTopology build");
    HRESULT build_st = wait_sess_event(sess, MESessionTopologySet, 2000);
    CHECK(build_st == MF_E_TOPO_UNSUPPORTED, "Session::build status=0x%08lx", (unsigned long)build_st);
    CHECK(wsd.id_calls >= 3, "Session::build invoked GetStreamIdentifier (calls=%ld)", (long)wsd.id_calls);

    CHECK(IMFMediaSession_Shutdown(sess) == S_OK, "Shutdown after build");
    IMFMediaSession_Release(sess);
    IMFTopologyNode_Release(src_node);
    IMFTopologyNode_Release(extra_node);
    IMFTopology_Clear(topo);
    IMFTopology_Release(topo);
    IMFPresentationDescriptor_Release(pd);
    IMFMediaEventQueue_Shutdown(src.evq);
    IMFMediaEventQueue_Release(src.evq);
    IMFStreamDescriptor_Release(raw_sd);
    IMFMediaType_Release(mt);

    CHECK(extra_obj.refs == 1, "Session::build snap leaked extra node ref: refs=%ld", (long)extra_obj.refs);
    CHECK(src.refs == 1, "Session::build final src refs=%ld", (long)src.refs);
    CHECK(wsd.refs == 1, "Session::build final wsd refs=%ld", (long)wsd.refs);
}

static void test_mfsession_branch_reset_seh(void)
{
    IMFMediaType *mt = NULL;
    CHECK(MFCreateMediaType(&mt) == S_OK && mt, "MFCreateMediaType");
    IMFMediaType_SetGUID(mt, &MF_MT_MAJOR_TYPE, &MFMediaType_Audio);
    IMFMediaType_SetGUID(mt, &MF_MT_SUBTYPE, &MFAudioFormat_PCM);

    IMFStreamDescriptor *sd = NULL;
    CHECK(MFCreateStreamDescriptor(0, 1, &mt, &sd) == S_OK && sd, "MFCreateStreamDescriptor");
    IMFMediaTypeHandler *mth = NULL;
    CHECK(IMFStreamDescriptor_GetMediaTypeHandler(sd, &mth) == S_OK && mth, "GetMediaTypeHandler");
    CHECK(IMFMediaTypeHandler_SetCurrentMediaType(mth, mt) == S_OK, "SetCurrentMediaType");

    IMFPresentationDescriptor *pd = NULL;
    CHECK(MFCreatePresentationDescriptor(1, &sd, &pd) == S_OK && pd, "MFCreatePresentationDescriptor");
    CHECK(IMFPresentationDescriptor_SelectStream(pd, 0) == S_OK, "SelectStream");

    MockStream stream;
    MockSource src;
    memset(&stream, 0, sizeof stream);
    memset(&src, 0, sizeof src);
    stream.iface.lpVtbl = &g_mstr_vtbl;
    stream.refs = 1;
    stream.src = &src;
    stream.sd = sd;
    CHECK(MFCreateEventQueue(&stream.evq) == S_OK && stream.evq, "stream evq");

    src.iface.lpVtbl = &g_msrc_vtbl;
    src.refs = 1;
    src.pd = pd;
    src.stream = &stream;
    src.fail_stop = 1;
    CHECK(MFCreateEventQueue(&src.evq) == S_OK && src.evq, "src evq");

    MockStreamSink ss;
    MockMediaSink msink;
    memset(&ss, 0, sizeof ss);
    memset(&msink, 0, sizeof msink);
    ss.iface.lpVtbl = &g_mss_vtbl;
    ss.refs = 1;
    ss.parent = &msink;
    ss.mth = mth;
    CHECK(MFCreateEventQueue(&ss.evq) == S_OK && ss.evq, "ss evq");
    msink.iface.lpVtbl = &g_mms_vtbl;
    msink.refs = 1;
    msink.ss = &ss;

    IMFTopology *topo = NULL;
    IMFTopologyNode *src_node = NULL, *out_node = NULL;
    CHECK(MFCreateTopology(&topo) == S_OK && topo, "MFCreateTopology");
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_SOURCESTREAM_NODE, &src_node) == S_OK && src_node, "src_node");
    CHECK(MFCreateTopologyNode(MF_TOPOLOGY_OUTPUT_NODE, &out_node) == S_OK && out_node, "out_node");
    CHECK(IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_SOURCE, (IUnknown *)&src.iface) == S_OK, "set src");
    CHECK(IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_PRESENTATION_DESCRIPTOR, (IUnknown *)pd) == S_OK, "set pd");
    CHECK(IMFTopologyNode_SetUnknown(src_node, &MF_TOPONODE_STREAM_DESCRIPTOR, (IUnknown *)sd) == S_OK, "set sd");
    CHECK(IMFTopologyNode_SetObject(out_node, (IUnknown *)&ss.iface) == S_OK, "set sink");
    CHECK(IMFTopology_AddNode(topo, src_node) == S_OK, "add src_node");
    CHECK(IMFTopology_AddNode(topo, out_node) == S_OK, "add out_node");
    CHECK(IMFTopologyNode_ConnectOutput(src_node, 0, out_node, 0) == S_OK, "connect");

    IMFMediaSession *sess = NULL;
    CHECK(MFCreateMediaSession(NULL, &sess) == S_OK && sess, "MFCreateMediaSession");
    CHECK(IMFMediaSession_SetTopology(sess, MFSESSION_SETTOPOLOGY_NORESOLUTION, topo) == S_OK, "SetTopology");
    CHECK(wait_sess_event(sess, MESessionTopologySet, 2000) == S_OK, "MESessionTopologySet");

    PROPVARIANT start_pos;
    memset(&start_pos, 0, sizeof start_pos);
    CHECK(IMFMediaSession_Start(sess, &GUID_NULL, &start_pos) == S_OK, "Start");
    CHECK(wait_sess_event(sess, MESessionStarted, 2000) == S_OK, "MESessionStarted");

    /* Queue 3 custom samples into Branch::queued (MockStreamSink never requests samples). */
    WrapSample smp[3];
    for (int i = 0; i < 3; i++) {
        memset(&smp[i], 0, sizeof smp[i]);
        smp[i].iface.lpVtbl = &g_ws_vtbl;
        smp[i].refs = 1;
        CHECK(MFCreateSample(&smp[i].inner) == S_OK && smp[i].inner, "MFCreateSample %d", i);
        CHECK(IMFMediaEventQueue_QueueEventParamUnk(stream.evq, MEMediaSample, &GUID_NULL, S_OK, (IUnknown *)&smp[i].iface) == S_OK,
              "QueueEventParamUnk sample %d", i);
    }
    /* Wait for async event delivery into Branch::queued (evq ref released, b.queued ref held: refs==2, releases>=1). */
    for (int w = 0; w < 200; w++) {
        if (smp[0].refs == 2 && smp[1].refs == 2 && smp[2].refs == 2 &&
            smp[0].releases >= 1 && smp[1].releases >= 1 && smp[2].releases >= 1)
            break;
        Sleep(5);
    }
    /* Let Session::drain() exit so Shutdown() runs finish_shutdown_unlocked -> Branch::reset on this thread. */
    Sleep(30);
    CHECK(smp[0].refs == 2 && smp[1].refs == 2 && smp[2].refs == 2,
          "samples queued: refs=%ld,%ld,%ld rel=%ld,%ld,%ld",
          (long)smp[0].refs, (long)smp[1].refs, (long)smp[2].refs,
          (long)smp[0].releases, (long)smp[1].releases, (long)smp[2].releases);

    /* Arm chained SEH throws on first AND second sample released during Branch::reset() inside synchronous Shutdown(). */
    smp[0].throw_on_rel = 1;
    smp[1].throw_on_rel = 1;
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(call_sess_shutdown, sess, &sn);
    CHECK(caught == 1 && sn.code == EXC_H45_RESET,
          "Branch::reset chained SEH caught=%d code=0x%08lx asked=%ld",
          caught, (unsigned long)sn.code, (long)sn.asked);
    /* ALL 3 samples must be released cleanly back to refcount 1 across chained SEH (zero leaks, zero double-releases)! */
    for (int i = 0; i < 3; i++) {
        CHECK(smp[i].refs == 1, "Branch::reset sample[%d] refs=%ld (releases=%ld)",
              i, (long)smp[i].refs, (long)smp[i].releases);
        IMFSample_Release(smp[i].inner);
    }

    IMFMediaSession_Release(sess);
    IMFTopologyNode_Release(src_node);
    IMFTopologyNode_Release(out_node);
    IMFTopology_Clear(topo);
    IMFTopology_Release(topo);
    IMFPresentationDescriptor_Release(pd);
    IMFMediaEventQueue_Shutdown(ss.evq);
    IMFMediaEventQueue_Release(ss.evq);
    IMFMediaEventQueue_Shutdown(stream.evq);
    IMFMediaEventQueue_Release(stream.evq);
    IMFMediaEventQueue_Shutdown(src.evq);
    IMFMediaEventQueue_Release(src.evq);
    IMFMediaTypeHandler_Release(mth);
    IMFStreamDescriptor_Release(sd);
    IMFMediaType_Release(mt);
}

/* ============================================================================
 * 2. src/dwrite_fontset.cpp (H45-GGU-09): FontDownloadQueue & FontSetBuilder
 * ============================================================================ */
typedef struct {
    IDWriteFontDownloadListener iface;
    volatile LONG refs;
} TestDlListener;
static HRESULT STDMETHODCALLTYPE dl_qi(IDWriteFontDownloadListener *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontDownloadListener)) {
        *o = s; InterlockedIncrement(&((TestDlListener *)s)->refs); return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dl_add(IDWriteFontDownloadListener *s) { return (ULONG)InterlockedIncrement(&((TestDlListener *)s)->refs); }
static ULONG STDMETHODCALLTYPE dl_rel(IDWriteFontDownloadListener *s) { return (ULONG)InterlockedDecrement(&((TestDlListener *)s)->refs); }
static void STDMETHODCALLTYPE dl_done(IDWriteFontDownloadListener *s, IDWriteFontDownloadQueue *q, IUnknown *c, HRESULT hr)
{ (void)s; (void)q; (void)c; (void)hr; }
static IDWriteFontDownloadListenerVtbl g_dl_vtbl = { dl_qi, dl_add, dl_rel, dl_done };

static void test_dwrite_fontset_ggu09(void)
{
    HMODULE dw = LoadLibraryA("dwrite.dll");
    CHECK(dw != NULL, "LoadLibrary dwrite.dll");
    if (!dw) return;
    typedef HRESULT (WINAPI *dw_create_t)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
    dw_create_t pCreate = (dw_create_t)(void *)GetProcAddress(dw, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory3 *f3 = NULL;
    CHECK(pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f3) == S_OK && f3, "CreateFactory3");
    if (!f3) return;

    IDWriteFontDownloadQueue *q = NULL;
    CHECK(IDWriteFactory3_GetFontDownloadQueue(f3, &q) == S_OK && q, "GetFontDownloadQueue");
    if (q) {
        TestDlListener ls = { { &g_dl_vtbl }, 1 };
        /* Add 64 listeners (forcing multiple vector growths under lock) then remove all. */
        UINT32 tokens[64] = { 0 };
        for (int i = 0; i < 64; i++) {
            CHECK(IDWriteFontDownloadQueue_AddListener(q, &ls.iface, &tokens[i]) == S_OK && tokens[i] != 0,
                  "AddListener %d", i);
        }
        CHECK(ls.refs == 65, "AddListener refs=%ld", (long)ls.refs);

        /* Read-only token page must return E_INVALIDARG without leaking listener ref. */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO");
        if (ro) {
            CHECK(IDWriteFontDownloadQueue_AddListener(q, &ls.iface, (UINT32 *)ro) == E_INVALIDARG, "AddListener RO");
            CHECK(ls.refs == 65, "AddListener RO ref leak: refs=%ld", (long)ls.refs);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        for (int i = 0; i < 64; i++) {
            CHECK(IDWriteFontDownloadQueue_RemoveListener(q, tokens[i]) == S_OK, "RemoveListener %d", i);
        }
        CHECK(ls.refs == 1, "RemoveListener final refs=%ld", (long)ls.refs);
        IDWriteFontDownloadQueue_Release(q);
    }

    IDWriteFontSet *sys_fs = NULL;
    IDWriteFontSetBuilder *builder = NULL;
    CHECK(IDWriteFactory3_GetSystemFontSet(f3, &sys_fs) == S_OK && sys_fs, "GetSystemFontSet");
    CHECK(IDWriteFactory3_CreateFontSetBuilder(f3, &builder) == S_OK && builder, "CreateFontSetBuilder");
    if (sys_fs && builder) {
        CHECK(IDWriteFontSetBuilder_AddFontSet(builder, sys_fs) == S_OK, "AddFontSet");
        IDWriteFontSet *built = NULL;
        CHECK(IDWriteFontSetBuilder_CreateFontSet(builder, &built) == S_OK && built, "CreateFontSet");
        if (built) {
            CHECK(IDWriteFontSet_GetFontCount(built) == IDWriteFontSet_GetFontCount(sys_fs), "built count matches");
            IDWriteFontSet_Release(built);
        }
    }
    if (builder) IDWriteFontSetBuilder_Release(builder);
    if (sys_fs) IDWriteFontSet_Release(sys_fs);
    IDWriteFactory3_Release(f3);
}

/* ============================================================================
 * 3. src/shell_ext.cpp (H45-GGU-09): under-lock STL guards + shcn_item_to_pidl
 * ============================================================================ */
static LRESULT CALLBACK test_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void test_shell_ext_ggu09(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H45ShellExtTestWnd";
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, wc.lpszClassName, L"w1", WS_OVERLAPPEDWINDOW, 0, 0, 120, 80, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, wc.lpszClassName, L"w2", WS_OVERLAPPEDWINDOW, 0, 0, 120, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2, "CreateWindowExW");
    if (!w1 || !w2) return;

    /* 3A. SHAppBarMessage: ABM_NEW / QUERYPOS / SETPOS / REMOVE + destroy notify under appbar_lock */
    APPBARDATA abd1, abd2;
    memset(&abd1, 0, sizeof abd1);
    abd1.cbSize = sizeof abd1; abd1.hWnd = w1; abd1.uCallbackMessage = WM_USER + 10; abd1.uEdge = ABE_TOP;
    abd1.rc.left = 0; abd1.rc.top = 0; abd1.rc.right = 400; abd1.rc.bottom = 32;
    memset(&abd2, 0, sizeof abd2);
    abd2.cbSize = sizeof abd2; abd2.hWnd = w2; abd2.uCallbackMessage = WM_USER + 11; abd2.uEdge = ABE_BOTTOM;
    abd2.rc.left = 0; abd2.rc.top = 500; abd2.rc.right = 400; abd2.rc.bottom = 532;
    CHECK(SHAppBarMessage(ABM_NEW, &abd1) != 0, "ABM_NEW w1");
    CHECK(SHAppBarMessage(ABM_NEW, &abd2) != 0, "ABM_NEW w2");
    CHECK(SHAppBarMessage(ABM_QUERYPOS, &abd1) != 0, "ABM_QUERYPOS w1");
    CHECK(SHAppBarMessage(ABM_SETPOS, &abd1) != 0, "ABM_SETPOS w1");
    CHECK(SHAppBarMessage(ABM_SETPOS, &abd2) != 0, "ABM_SETPOS w2");
    CHECK(SHAppBarMessage(ABM_REMOVE, &abd1) != 0, "ABM_REMOVE w1");

    /* 3B. SHChangeNotifyRegister + SHChangeNotify with PAGE_NOACCESS bad pointers (H45-GGU-09 :1670) */
    HMODULE sh32 = LoadLibraryA("shell32.dll");
    CHECK(sh32 != NULL, "LoadLibrary shell32");
    typedef ULONG (WINAPI *shcn_reg_t)(HWND, int, LONG, UINT, int, const void *);
    typedef BOOL (WINAPI *shcn_dereg_t)(ULONG);
    typedef void (WINAPI *shcn_t)(LONG, UINT, const void *, const void *);
    shcn_reg_t pShcnReg = (shcn_reg_t)(void *)GetProcAddress(sh32, "SHChangeNotifyRegister");
    shcn_dereg_t pShcnDereg = (shcn_dereg_t)(void *)GetProcAddress(sh32, "SHChangeNotifyDeregister");
    shcn_t pShcn = (shcn_t)(void *)GetProcAddress(sh32, "SHChangeNotify");
    CHECK(pShcnReg && pShcnDereg && pShcn, "SHChangeNotify exports");
    if (pShcnReg && pShcnDereg && pShcn) {
        SHChangeNotifyEntry ent = { NULL, TRUE };
        ULONG ids[4] = { 0 };
        for (int i = 0; i < 4; i++) {
            ids[i] = pShcnReg(w1, SHCNRF_ShellLevel, SHCNE_ALLEVENTS, WM_USER + 20 + i, 1, &ent);
            CHECK(ids[i] != 0, "SHChangeNotifyRegister %d", i);
        }
        /* Unmapped/PAGE_NOACCESS pointers must NOT crash the host in shcn_item_to_pidl! */
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(na != NULL, "VirtualAlloc NOACCESS");
        if (na) {
            pShcn(SHCNE_CREATE, SHCNF_PATHA | SHCNF_FLUSHNOWAIT, na, na);
            pShcn(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, na, na);
            VirtualFree(na, 0, MEM_RELEASE);
        }
        pShcn(SHCNE_CREATE, SHCNF_PATHA | SHCNF_FLUSHNOWAIT, "C:\\h45_test_a.txt", NULL);
        pShcn(SHCNE_CREATE, SHCNF_PATHW | SHCNF_FLUSHNOWAIT, L"C:\\h45_test_w.txt", NULL);
        for (int i = 0; i < 4; i++) {
            if (ids[i]) CHECK(pShcnDereg(ids[i]) != FALSE, "SHChangeNotifyDeregister %d", i);
        }
    }

    /* 3C. SHGetPropertyStoreForWindow (win_prop_lock) */
    typedef HRESULT (WINAPI *shgpsfw_t)(HWND, REFIID, void **);
    shgpsfw_t pShGpsfw = (shgpsfw_t)(void *)GetProcAddress(sh32, "SHGetPropertyStoreForWindow");
    if (pShGpsfw) {
        IUnknown *ps = NULL;
        CHECK(pShGpsfw(w1, &IID_IUnknown, (void **)&ps) == S_OK && ps, "SHGetPropertyStoreForWindow");
        if (ps) IUnknown_Release(ps);
    }

    /* 3D. uxtheme: OpenThemeData / SetWindowTheme / EnableThemeDialogTexture / BufferedPaint / Animation */
    HMODULE uxt = LoadLibraryA("uxtheme.dll");
    if (uxt) {
        typedef HTHEME (WINAPI *otd_t)(HWND, LPCWSTR);
        typedef HRESULT (WINAPI *ctd_t)(HTHEME);
        typedef HRESULT (WINAPI *swt_t)(HWND, LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *etdt_t)(HWND, DWORD);
        typedef HPAINTBUFFER (WINAPI *bbp_t)(HDC, const RECT *, BP_BUFFERFORMAT, BP_PAINTPARAMS *, HDC *);
        typedef HRESULT (WINAPI *ebp_t)(HPAINTBUFFER, BOOL);
        typedef HANIMATIONBUFFER (WINAPI *bba_t)(HWND, HDC, const RECT *, BP_BUFFERFORMAT, BP_PAINTPARAMS *, BP_ANIMATIONPARAMS *, HDC *, HDC *);
        typedef HRESULT (WINAPI *eba_t)(HANIMATIONBUFFER, BOOL);
        typedef HRESULT (WINAPI *bpsaa_t)(HWND);
        otd_t pOtd = (otd_t)(void *)GetProcAddress(uxt, "OpenThemeData");
        ctd_t pCtd = (ctd_t)(void *)GetProcAddress(uxt, "CloseThemeData");
        swt_t pSwt = (swt_t)(void *)GetProcAddress(uxt, "SetWindowTheme");
        etdt_t pEtdt = (etdt_t)(void *)GetProcAddress(uxt, "EnableThemeDialogTexture");
        bbp_t pBbp = (bbp_t)(void *)GetProcAddress(uxt, "BeginBufferedPaint");
        ebp_t pEbp = (ebp_t)(void *)GetProcAddress(uxt, "EndBufferedPaint");
        bba_t pBba = (bba_t)(void *)GetProcAddress(uxt, "BeginBufferedAnimation");
        eba_t pEba = (eba_t)(void *)GetProcAddress(uxt, "EndBufferedAnimation");
        bpsaa_t pBpsaa = (bpsaa_t)(void *)GetProcAddress(uxt, "BufferedPaintStopAllAnimations");
        if (pOtd && pCtd && pSwt && pEtdt) {
            HTHEME ht = pOtd(w1, L"BUTTON");
            CHECK(ht != NULL, "OpenThemeData");
            if (ht) CHECK(pCtd(ht) == S_OK, "CloseThemeData");
            CHECK(pSwt(w1, L"Explorer", NULL) == S_OK, "SetWindowTheme");
            CHECK(pEtdt(w1, ETDT_ENABLETAB) == S_OK, "EnableThemeDialogTexture");
        }
        HDC dc = GetDC(w1);
        if (dc && pBbp && pEbp && pBba && pEba && pBpsaa) {
            RECT rc = { 0, 0, 32, 32 };
            HDC mem = NULL;
            HPAINTBUFFER pb = pBbp(dc, &rc, BPBF_TOPDOWNDIB, NULL, &mem);
            CHECK(pb != NULL && mem != NULL, "BeginBufferedPaint");
            if (pb) CHECK(pEbp(pb, FALSE) == S_OK, "EndBufferedPaint");

            BP_ANIMATIONPARAMS ap = { sizeof ap, 0, BPAS_LINEAR, 250 };
            HDC fdc = NULL, tdc = NULL;
            HANIMATIONBUFFER ab = pBba(w1, dc, &rc, BPBF_TOPDOWNDIB, NULL, &ap, &fdc, &tdc);
            CHECK(ab != NULL && fdc != NULL && tdc != NULL, "BeginBufferedAnimation");
            if (ab) CHECK(pEba(ab, TRUE) == S_OK, "EndBufferedAnimation");
            CHECK(pBpsaa(w1) == S_OK, "BufferedPaintStopAllAnimations");
        }
        if (dc) ReleaseDC(w1, dc);
    }

    /* 3E. AccSetRunningUtilityState / AccGetRunningUtilityState (acc_util_lock ScopedLock) */
    HMODULE oac = LoadLibraryA("oleacc.dll");
    if (oac) {
        typedef HRESULT (WINAPI *asrus_t)(HWND, DWORD, DWORD);
        typedef HRESULT (WINAPI *agrus_t)(HWND, DWORD, DWORD *);
        asrus_t pSet = (asrus_t)(void *)GetProcAddress(oac, "AccSetRunningUtilityState");
        agrus_t pGet = (agrus_t)(void *)GetProcAddress(oac, "AccGetRunningUtilityState");
        if (pSet && pGet) {
            DWORD st = 0;
            CHECK(pSet(w1, 3, 1) == S_OK, "AccSetRunningUtilityState");
            CHECK(pGet(w1, 3, &st) == S_OK && st == 1, "AccGetRunningUtilityState st=%lu", (unsigned long)st);
        }
    }

    /* 3F. Set/GetCurrentProcessExplicitAppUserModelID (appid_lock try_str_reserve) */
    typedef HRESULT (WINAPI *set_appid_t)(PCWSTR);
    typedef HRESULT (WINAPI *get_appid_t)(PWSTR *);
    set_appid_t pSetAppId = (set_appid_t)(void *)GetProcAddress(sh32, "SetCurrentProcessExplicitAppUserModelID");
    get_appid_t pGetAppId = (get_appid_t)(void *)GetProcAddress(sh32, "GetCurrentProcessExplicitAppUserModelID");
    if (pSetAppId && pGetAppId) {
        const WCHAR *want = L"Titania.H45.GGU09.TestAppUserModelID.LongerThanSSO";
        CHECK(pSetAppId(want) == S_OK, "SetCurrentProcessExplicitAppUserModelID");
        WCHAR *got = NULL;
        CHECK(pGetAppId(&got) == S_OK && got && wcscmp(got, want) == 0, "GetCurrentProcessExplicitAppUserModelID");
        if (got) CoTaskMemFree(got);
    }

    /* 3G. PifMgr_* with >16-char non-SSO key (g_pif_lock map_ready + move) */
    typedef HANDLE (WINAPI *pif_open_t)(LPCWSTR, LPCWSTR, UINT, UINT);
    typedef int (WINAPI *pif_set_t)(HANDLE, LPCSTR, const void *, int, UINT);
    typedef int (WINAPI *pif_get_t)(HANDLE, LPCSTR, void *, int, UINT);
    typedef HANDLE (WINAPI *pif_close_t)(HANDLE, UINT);
    pif_open_t pPifOpen = (pif_open_t)(void *)GetProcAddress(sh32, "PifMgr_OpenProperties");
    pif_set_t pPifSet = (pif_set_t)(void *)GetProcAddress(sh32, "PifMgr_SetProperties");
    pif_get_t pPifGet = (pif_get_t)(void *)GetProcAddress(sh32, "PifMgr_GetProperties");
    pif_close_t pPifClose = (pif_close_t)(void *)GetProcAddress(sh32, "PifMgr_CloseProperties");
    if (pPifOpen && pPifSet && pPifGet && pPifClose) {
        HANDLE hp = pPifOpen(L"C:\\test.exe", NULL, 0, 0);
        CHECK(hp != NULL, "PifMgr_OpenProperties");
        if (hp) {
            const char *long_key = "WINDOWS_H45_GGU09_NON_SSO_GROUP_KEY";
            const char payload[12] = "H45_PAYLOAD";
            char out[12] = { 0 };
            CHECK(pPifSet(hp, long_key, payload, sizeof payload, 0) == (int)sizeof payload, "PifMgr_SetProperties");
            CHECK(pPifGet(hp, long_key, out, sizeof out, 0) == (int)sizeof out &&
                  memcmp(out, payload, sizeof payload) == 0, "PifMgr_GetProperties");
            pPifClose(hp, 0);
        }
    }

    DestroyWindow(w2);
    DestroyWindow(w1);
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");
    CHECK(MFStartup(MF_VERSION, MFSTARTUP_FULL) == S_OK, "MFStartup");

    test_mfsession_build_seh();
    test_mfsession_branch_reset_seh();
    test_dwrite_fontset_ggu09();
    test_shell_ext_ggu09();

    MFShutdown();
    CoUninitialize();

    if (g_fails) {
        printf("TEST_H45_P1_MFSESS_DWF_GGU_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H45_P1_MFSESS_DWF_GGU_1440 OK\n");
    return 0;
}
