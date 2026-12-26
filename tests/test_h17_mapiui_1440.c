/*
 * Regression test for Hunt-17 MAPI/UI/Web/FeClient batch:
 *   1. src/mapi32.cpp (SIB-H17IB-7): HrGetPropAccess (AccState), HrAddColumnsEx
 *      (AddColsState), GetProps/alloc_more, MapiMemoryStream::CopyTo, and
 *      WrapCompressedRTFStream pass guest-heap pointers (<2GiB on i386) to guest
 *      callbacks/COM instead of host-heap SEH boxes or host stack.
 *   2. src/mapi32.cpp (SIB-H17AE-19): GetPropsState, ListState, CopyState,
 *      AccState, and AddColsState UnwindUndo use at_end=false (nested SEH inside
 *      guest free_fn during SEH unwind does NOT wedge tt_nosuspend; TerminateThread
 *      during GetPropList does not run tt_heap_free under at_end=true).
 *   3. src/shdocvw.cpp (H17H-9): UrlSearchHookImpl::TranslateWithSearchContext
 *      pins `this` (no SelfPin UAF when GetSearchUrl drops last ref), stages
 *      pbstr on guest heap, and commits lpwszSearchURL via tt_poke_copy without
 *      faulting or leaking BSTR if GetSearchUrl makes lpwszSearchURL read-only.
 *   4. src/ui_satellites.cpp (SIB-H17IB-8): CommonPropertySheetUIW stages
 *      PROPSHEETUI_INFO, SETRESULT_INFO, and PROPSHEETUI_INFO_HEADER on guest
 *      heap (and handles unmapped pResult); DCIBeginAccess stages RECT on guest heap.
 *   5. src/p3_nobuiltin_a.cpp (SIB-H17AE-20, SIB-H17IB-8): EfsClientReadFileRaw /
 *      EfsClientWriteFileRaw use at_end=false for tt_heap_free (with host-only
 *      at_end=true fd/wipe cleanup), stage pulLength on guest heap; WDS dispatch
 *      passes guest-heap pData and survives SEH unwind.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <prsht.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
static const char *volatile g_step = "init";

static void failf(const char *file, int line, const char *fmt, ...)
{
    va_list ap;
    printf("FAIL [%s:%d] (%s): ", file, line, g_step);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
    g_fails++;
}

#define CHECK(cond, ...) do { if (!(cond)) failf(__FILE__, __LINE__, __VA_ARGS__); } while (0)

/* ---- Dual-arch SEH __try/__except helper ---- */
struct seh_node {
    volatile DWORD code;
    volatile LONG caught;
};
#ifdef __x86_64__
int mapiui_seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char mapiui_seh_land[];
__asm__(
    ".text\n.globl mapiui_seh_call\n.def mapiui_seh_call; .scl 2; .type 32; .endef\n.seh_proc mapiui_seh_call\nmapiui_seh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler mapiui_seh_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl mapiui_seh_land\nmapiui_seh_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION mapiui_seh_handler(
    EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if ((r->ExceptionFlags & 0x66) || n->caught) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    n->caught = 1;
    RtlUnwindEx(frame, mapiui_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct mapiui_seh_frame {
    struct mapiui_seh_frame *prev;
    void *handler;
    struct seh_node *n;
    jmp_buf jb;
};
static EXCEPTION_DISPOSITION __cdecl mapiui_seh_handler(
    EXCEPTION_RECORD *r, struct mapiui_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if ((r->ExceptionFlags & 6) || f->n->caught) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    f->n->caught = 1;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int mapiui_seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct mapiui_seh_frame f;
    f.prev = (struct mapiui_seh_frame *)__readfsdword(0);
    f.handler = (void *)mapiui_seh_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg);
    else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void check_guest_vm(const void *p, const char *what)
{
    CHECK(p != NULL, "%s: pointer is NULL", what);
    if (!p) return;
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(p, &mbi, sizeof(mbi));
    CHECK(r == sizeof(mbi) && mbi.State == MEM_COMMIT,
          "%s: ptr=%p not in committed guest VM (vq=%lu state=0x%lx)",
          what, p, (unsigned long)r, (unsigned long)mbi.State);
#if !defined(_WIN64)
    CHECK((uintptr_t)p < 0x7FFF0000u, "%s: i386 ptr=%p exceeds 2GiB user limit", what, p);
#endif
}

static void check_guest_heap(const void *p, const char *what)
{
    check_guest_vm(p, what);
    if (!p) return;
    CHECK(HeapValidate(GetProcessHeap(), 0, p) != 0,
          "%s: ptr=%p failed HeapValidate(GetProcessHeap())", what, p);
}

static void check_in_guest_heap(const void *p, const char *what)
{
    check_guest_vm(p, what);
    if (!p) return;
    HANDLE h = GetProcessHeap();
    if (HeapValidate(h, 0, p)) return;
    PROCESS_HEAP_ENTRY e;
    memset(&e, 0, sizeof(e));
    int found = 0;
    while (HeapWalk(h, &e)) {
        if ((e.wFlags & PROCESS_HEAP_ENTRY_BUSY) && e.lpData) {
            uintptr_t lo = (uintptr_t)e.lpData;
            uintptr_t hi = lo + e.cbData;
            if ((uintptr_t)p >= lo && (uintptr_t)p < hi) { found = 1; break; }
        }
    }
    CHECK(found, "%s: ptr=%p not inside any process heap block", what, p);
}

typedef struct {
    HANDLE h;
    volatile LONG *tick;
    volatile LONG *done;
    DWORD prev;
    LONG delta;
} SuspReq;

static DWORD WINAPI susp_helper_proc(void *p)
{
    SuspReq *r = (SuspReq *)p;
    r->prev = SuspendThread(r->h);
    if (r->prev != (DWORD)-1) {
        LONG t1 = InterlockedCompareExchange(r->tick, 0, 0);
        Sleep(25);
        LONG t2 = InterlockedCompareExchange(r->tick, 0, 0);
        r->delta = t2 - t1;
        ResumeThread(r->h);
    }
    InterlockedExchange(r->done, 1);
    return 0;
}

static void check_current_thread_suspendable(const char *label)
{
    HANDLE dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                          &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) != 0,
          "%s: DuplicateHandle failed", label);
    if (!dup) return;
    volatile LONG tick = 0, done = 0;
    SuspReq req = { dup, &tick, &done, (DWORD)-1, -1 };
    HANDLE h = CreateThread(NULL, 0, susp_helper_proc, &req, 0, NULL);
    CHECK(h != NULL, "%s: CreateThread failed", label);
    if (h) {
        DWORD t0 = GetTickCount();
        while (!InterlockedCompareExchange(&done, 0, 0) && (GetTickCount() - t0) < 400) {
            InterlockedIncrement(&tick);
            YieldProcessor();
        }
        LONG fin = InterlockedCompareExchange(&done, 0, 0);
        CHECK(fin != 0 && req.prev != (DWORD)-1 && req.delta == 0,
              "%s: thread not actually suspended (tt_nosuspend leaked: done=%ld prev=%lu delta=%ld)",
              label, (long)fin, (unsigned long)req.prev, (long)req.delta);
        if (fin) WaitForSingleObject(h, 500);
        else { TerminateThread(h, 0); WaitForSingleObject(h, 500); }
        CloseHandle(h);
    }
    CloseHandle(dup);
}

/* ============================================================================
 * 1 & 2. MAPI32: SIB-H17IB-7 (guest-heap staging) + SIB-H17AE-19 (at_end=false)
 * ============================================================================ */
typedef struct { ULONG cb; BYTE *lpb; } MapiSBinary;
typedef union {
    SHORT i;
    LONG l;
    ULONG ul;
    LONGLONG li;
    LPSTR lpszA;
    LPWSTR lpszW;
    MapiSBinary bin;
    SCODE err;
} MapiPV;
typedef struct {
    ULONG ulPropTag;
    ULONG dwAlignPad;
    MapiPV Value;
} MapiSPropValue;
typedef struct {
    ULONG cValues;
    ULONG aulPropTag[1];
} MapiSPropTagArray;

typedef SCODE (WINAPI *pfn_MAPIAllocateBuffer)(ULONG, LPVOID *);
typedef SCODE (WINAPI *pfn_MAPIAllocateMore)(ULONG, LPVOID, LPVOID *);
typedef ULONG (WINAPI *pfn_MAPIFreeBuffer)(LPVOID);
typedef SCODE (WINAPI *pfn_CreateIProp)(const GUID *, pfn_MAPIAllocateBuffer, pfn_MAPIAllocateMore, pfn_MAPIFreeBuffer, LPVOID, void **);
typedef HRESULT (WINAPI *pfn_HrAddColumnsEx)(void *, MapiSPropTagArray *, pfn_MAPIAllocateBuffer, pfn_MAPIFreeBuffer, void *);
typedef HRESULT (WINAPI *pfn_OpenStreamOnFile)(pfn_MAPIAllocateBuffer, pfn_MAPIFreeBuffer, ULONG, LPCSTR, LPCSTR, void **);
typedef HRESULT (WINAPI *pfn_WrapCompressedRTFStream)(void *, ULONG, void **);

typedef struct MapiIPropDataVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetLastError)(void *, HRESULT, ULONG, void **);
    HRESULT (WINAPI *SaveChanges)(void *, ULONG);
    HRESULT (WINAPI *GetProps)(void *, MapiSPropTagArray *, ULONG, ULONG *, MapiSPropValue **);
    HRESULT (WINAPI *GetPropList)(void *, ULONG, MapiSPropTagArray **);
    HRESULT (WINAPI *OpenProperty)(void *, ULONG, const GUID *, ULONG, ULONG, void **);
    HRESULT (WINAPI *SetProps)(void *, ULONG, MapiSPropValue *, void **);
    HRESULT (WINAPI *DeleteProps)(void *, MapiSPropTagArray *, void **);
    HRESULT (WINAPI *CopyTo)(void *, ULONG, const GUID *, MapiSPropTagArray *, ULONG_PTR, void *, const GUID *, LPVOID, ULONG, void **);
    HRESULT (WINAPI *CopyProps)(void *, MapiSPropTagArray *, ULONG_PTR, void *, const GUID *, LPVOID, ULONG, void **);
    HRESULT (WINAPI *GetNamesFromIDs)(void *, MapiSPropTagArray **, const GUID *, ULONG, ULONG *, void ***);
    HRESULT (WINAPI *GetIDsFromNames)(void *, ULONG, void **, ULONG, MapiSPropTagArray **);
    HRESULT (WINAPI *HrSetObjAccess)(void *, ULONG);
    HRESULT (WINAPI *HrSetPropAccess)(void *, MapiSPropTagArray *, ULONG *);
    HRESULT (WINAPI *HrGetPropAccess)(void *, MapiSPropTagArray **, ULONG **);
    HRESULT (WINAPI *HrAddObjProps)(void *, MapiSPropTagArray *, void **);
} MapiIPropDataVtbl;
typedef struct { MapiIPropDataVtbl *lpVtbl; } MapiIPropData;

static volatile int g_mapi_alloc_calls = 0;
static volatile int g_mapi_alloc_throw_on = 0;
static volatile int g_mapi_alloc_more_throw = 0;
static volatile int g_mapi_free_calls = 0;
static volatile int g_mapi_free_check_susp = 0;
static const char *volatile g_mapi_free_label = "";
static HANDLE g_mapi_list_ready = NULL;
static volatile int g_mapi_list_block = 0;

static SCODE WINAPI custom_mapi_alloc(ULONG cb, LPVOID *lppBuf)
{
    int n = ++g_mapi_alloc_calls;
    check_guest_heap(lppBuf, "MAPI custom_alloc lppBuf");
    if (g_mapi_list_block) {
        SetEvent(g_mapi_list_ready);
        Sleep(5000);
    }
    if (g_mapi_alloc_throw_on && n == g_mapi_alloc_throw_on) {
        g_mapi_free_check_susp = 1;
        RaiseException(0xE0001701u, 0, 0, NULL);
    }
    void *p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 8);
    if (!p) return E_OUTOFMEMORY;
    *lppBuf = p;
    return S_OK;
}

static SCODE WINAPI custom_mapi_alloc_more(ULONG cb, LPVOID lpObj, LPVOID *lppBuf)
{
    (void)lpObj;
    check_guest_heap(lppBuf, "MAPI custom_alloc_more lppBuf");
    if (g_mapi_alloc_more_throw) {
        g_mapi_free_check_susp = 1;
        RaiseException(0xE0001702u, 0, 0, NULL);
    }
    void *p = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb ? cb : 8);
    if (!p) return E_OUTOFMEMORY;
    *lppBuf = p;
    return S_OK;
}

static ULONG WINAPI custom_mapi_free(LPVOID p)
{
    g_mapi_free_calls++;
    if (p) HeapFree(GetProcessHeap(), 0, p);
    if (g_mapi_free_check_susp) {
        g_mapi_free_check_susp = 0;
        check_current_thread_suspendable(g_mapi_free_label);
    }
    return 0;
}

/* Mock guest IMAPITable for HrAddColumnsEx */
typedef struct MockMapiTable {
    void *lpVtbl[24];
    int query_cols_calls;
    int set_cols_calls;
} MockMapiTable;

static HRESULT WINAPI mock_tbl_qi(void *self, const GUID *riid, void **ppv) { (void)self; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mock_tbl_ar(void *self) { (void)self; return 1; }
static HRESULT WINAPI mock_tbl_stub(void *self) { (void)self; return E_NOTIMPL; }
static volatile int g_tbl_set_cols_throw = 0;
static HRESULT WINAPI mock_tbl_set_cols(void *self, MapiSPropTagArray *cols, ULONG flags)
{
    MockMapiTable *t = (MockMapiTable *)self;
    (void)flags;
    t->set_cols_calls++;
    check_guest_vm(cols, "HrAddColumnsEx SetColumns cols");
    if (g_tbl_set_cols_throw) {
        g_mapi_free_check_susp = 1;
        RaiseException(0xE0001707u, 0, 0, NULL);
    }
    return S_OK;
}
static HRESULT WINAPI mock_tbl_query_cols(void *self, ULONG flags, MapiSPropTagArray **lppCols)
{
    MockMapiTable *t = (MockMapiTable *)self;
    (void)flags;
    t->query_cols_calls++;
    check_guest_heap(lppCols, "HrAddColumnsEx QueryColumns lppCols");
    MapiSPropTagArray *a = (MapiSPropTagArray *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(ULONG) * 2);
    a->cValues = 1;
    a->aulPropTag[0] = 0x3001001Eu; /* PR_DISPLAY_NAME_A */
    *lppCols = a;
    return S_OK;
}

/* Mock guest IMAPIProp for CopyTo SEH test */
typedef struct MockDestProp {
    MapiIPropDataVtbl *lpVtbl;
} MockDestProp;
static HRESULT WINAPI mock_dest_set_props(void *self, ULONG c, MapiSPropValue *props, void **probs)
{
    (void)self; (void)c; (void)probs;
    check_guest_heap(props, "IPropData::CopyTo dest->SetProps staged");
    g_mapi_free_check_susp = 1;
    RaiseException(0xE0001705u, 0, 0, NULL);
    return S_OK;
}

/* Mock guest IStream for MapiMemoryStream::CopyTo and WrapCompressedRTFStream */
typedef struct MockMapiStream {
    IStreamVtbl *lpVtbl;
    int read_calls;
    int write_calls;
    int seek_calls;
} MockMapiStream;
static HRESULT WINAPI mms_qi(IStream *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mms_ar(IStream *s) { (void)s; return 1; }
static HRESULT WINAPI mms_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MockMapiStream *m = (MockMapiStream *)s;
    m->read_calls++;
    check_in_guest_heap(pv, "WrapCompressedRTFStream src->Read pv");
    check_in_guest_heap(pcbRead, "WrapCompressedRTFStream src->Read pcbRead");
    (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI mms_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MockMapiStream *m = (MockMapiStream *)s;
    m->write_calls++;
    check_in_guest_heap(pv, "MapiMemoryStream::CopyTo dst->Write pv");
    check_in_guest_heap(pcbWritten, "MapiMemoryStream::CopyTo dst->Write pcbWritten");
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT WINAPI mms_seek(IStream *s, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n)
{
    MockMapiStream *m = (MockMapiStream *)s;
    (void)d; (void)o;
    m->seek_calls++;
    if (n) {
        check_in_guest_heap(n, "flush_rtf_ctx raw->Seek plibNewPosition");
        n->QuadPart = 0;
    }
    return S_OK;
}
static HRESULT WINAPI mms_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return S_OK; }
static HRESULT WINAPI mms_copyto(IStream *s, IStream *p, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI mms_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT WINAPI mms_revert(IStream *s) { (void)s; return S_OK; }
static HRESULT WINAPI mms_lock(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)s; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mms_stat(IStream *s, STATSTG *p, DWORD f) { (void)s; (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI mms_clone(IStream *s, IStream **p) { (void)s; (void)p; return E_NOTIMPL; }

static IStreamVtbl g_mms_vtbl = {
    mms_qi, mms_ar, mms_ar, mms_read, mms_write, mms_seek, mms_setsize,
    mms_copyto, mms_commit, mms_revert, mms_lock, mms_lock, mms_stat, mms_clone
};

typedef struct {
    int mode; /* 0=GetProps, 1=AccState, 2=CopyState, 3=AddColsState */
    MapiIPropData *prop;
    pfn_HrAddColumnsEx pAddCols;
    MockMapiTable *tbl;
    MockDestProp *dest;
} MapiAtEndArg;

static void mapi_seh_inner(void *vp)
{
    MapiAtEndArg *a = (MapiAtEndArg *)vp;
    if (a->mode == 0) {
        ULONG c = 0; MapiSPropValue *v = NULL;
        a->prop->lpVtbl->GetProps(a->prop, NULL, 0, &c, &v);
    } else if (a->mode == 1) {
        MapiSPropTagArray *ta = NULL; ULONG *aa = NULL;
        a->prop->lpVtbl->HrGetPropAccess(a->prop, &ta, &aa);
    } else if (a->mode == 2) {
        a->prop->lpVtbl->CopyTo(a->prop, 0, NULL, NULL, 0, NULL, NULL, a->dest, 0, NULL);
    } else if (a->mode == 3) {
        struct { ULONG c; ULONG tags[1]; } nc = { 1, { 0x3002001Eu } };
        a->pAddCols(a->tbl, (MapiSPropTagArray *)&nc, custom_mapi_alloc, custom_mapi_free, NULL);
    }
}

static DWORD WINAPI mapi_atend_worker(void *vp)
{
    MapiAtEndArg *a = (MapiAtEndArg *)vp;
    static const char *names[4] = {
        "SIB-H17AE-19 GetPropsState",
        "SIB-H17AE-19 AccState",
        "SIB-H17AE-19 CopyState",
        "SIB-H17AE-19 AddColsState"
    };
    g_mapi_free_label = names[a->mode];
    struct seh_node sn = {0, 0};
    int caught = mapiui_seh_call(mapi_seh_inner, a, &sn);
    CHECK(caught && sn.caught && g_mapi_free_calls > 0 && g_mapi_free_check_susp == 0,
          "%s: unwind did not invoke free_fn (caught=%d free_calls=%d pend=%d)",
          names[a->mode], caught, (int)g_mapi_free_calls, (int)g_mapi_free_check_susp);
    check_current_thread_suspendable(names[a->mode]);
    return 0;
}

static DWORD WINAPI mapi_list_worker(void *vp)
{
    MapiIPropData *prop = (MapiIPropData *)vp;
    MapiSPropTagArray *tags = NULL;
    prop->lpVtbl->GetPropList(prop, 0, &tags);
    return 0;
}

static void test_mapi32(void)
{
    g_step = "mapi32";
    HMODULE hm = LoadLibraryA("mapi32.dll");
    CHECK(hm != NULL, "LoadLibraryA(mapi32.dll)");
    if (!hm) return;
    pfn_CreateIProp pCreateIProp = (pfn_CreateIProp)(void *)GetProcAddress(hm, "CreateIProp@24");
    if (!pCreateIProp) pCreateIProp = (pfn_CreateIProp)(void *)GetProcAddress(hm, "CreateIProp");
    pfn_HrAddColumnsEx pAddCols = (pfn_HrAddColumnsEx)(void *)GetProcAddress(hm, "HrAddColumnsEx@20");
    if (!pAddCols) pAddCols = (pfn_HrAddColumnsEx)(void *)GetProcAddress(hm, "HrAddColumnsEx");
    pfn_OpenStreamOnFile pOpenStm = (pfn_OpenStreamOnFile)(void *)GetProcAddress(hm, "OpenStreamOnFile");
    pfn_WrapCompressedRTFStream pWrapRtf = (pfn_WrapCompressedRTFStream)(void *)GetProcAddress(hm, "WrapCompressedRTFStream");
    CHECK(pCreateIProp && pAddCols && pOpenStm && pWrapRtf, "mapi32 exports missing");
    if (!pCreateIProp || !pAddCols || !pOpenStm || !pWrapRtf) { FreeLibrary(hm); return; }

    /* 1a. CreateIProp + SetProps + GetProps + HrGetPropAccess (SIB-H17IB-7) */
    MapiIPropData *prop = NULL;
    SCODE sc = pCreateIProp(NULL, custom_mapi_alloc, custom_mapi_alloc_more, custom_mapi_free, NULL, (void **)&prop);
    CHECK(sc == S_OK && prop != NULL, "CreateIProp sc=%#lx", (unsigned long)sc);
    if (prop) {
        MapiSPropValue sv;
        memset(&sv, 0, sizeof(sv));
        sv.ulPropTag = 0x3001001Eu; /* PR_DISPLAY_NAME_A (PT_STRING8) */
        sv.Value.lpszA = (LPSTR)"hello_mapi";
        HRESULT hr = prop->lpVtbl->SetProps(prop, 1, &sv, NULL);
        CHECK(hr == S_OK, "IPropData::SetProps hr=%#lx", (unsigned long)hr);

        /* Normal GetProps (checks alloc & alloc_more lppBuf are guest heap) */
        g_mapi_alloc_calls = 0; g_mapi_alloc_throw_on = 0; g_mapi_alloc_more_throw = 0; g_mapi_free_check_susp = 0;
        ULONG c = 0; MapiSPropValue *out = NULL;
        hr = prop->lpVtbl->GetProps(prop, NULL, 0, &c, &out);
        CHECK(hr == S_OK && c == 1 && out && out[0].Value.lpszA && strcmp(out[0].Value.lpszA, "hello_mapi") == 0,
              "IPropData::GetProps hr=%#lx c=%lu", (unsigned long)hr, (unsigned long)c);
        if (out) { HeapFree(GetProcessHeap(), 0, out[0].Value.lpszA); HeapFree(GetProcessHeap(), 0, out); }

        /* Normal HrGetPropAccess (SIB-H17IB-7: &st->tmem / &st->amem MUST be guest heap!) */
        g_mapi_alloc_calls = 0;
        MapiSPropTagArray *ta = NULL; ULONG *aa = NULL;
        hr = prop->lpVtbl->HrGetPropAccess(prop, &ta, &aa);
        CHECK(hr == S_OK && ta && aa && ta->cValues == 1, "HrGetPropAccess hr=%#lx", (unsigned long)hr);
        if (ta) HeapFree(GetProcessHeap(), 0, ta);
        if (aa) HeapFree(GetProcessHeap(), 0, aa);

        /* 1b. HrAddColumnsEx (SIB-H17IB-7: QueryColumns lppCols & alloc_fn lppBuf MUST be guest heap!) */
        MockMapiTable tbl;
        memset(&tbl, 0, sizeof(tbl));
        void *tbl_vtbl[24];
        for (int i = 0; i < 24; i++) tbl_vtbl[i] = (void *)mock_tbl_stub;
        tbl_vtbl[0] = (void *)mock_tbl_qi;
        tbl_vtbl[1] = (void *)mock_tbl_ar;
        tbl_vtbl[2] = (void *)mock_tbl_ar;
        tbl_vtbl[7] = (void *)mock_tbl_set_cols;
        tbl_vtbl[8] = (void *)mock_tbl_query_cols;
        *(void **)&tbl = (void *)tbl_vtbl;

        struct { ULONG c; ULONG tags[1]; } nc = { 1, { 0x3002001Eu } };
        g_mapi_alloc_calls = 0;
        hr = pAddCols(&tbl, (MapiSPropTagArray *)&nc, custom_mapi_alloc, custom_mapi_free, NULL);
        CHECK(hr == S_OK && tbl.query_cols_calls == 1 && tbl.set_cols_calls == 1,
              "HrAddColumnsEx hr=%#lx q=%d s=%d", (unsigned long)hr, tbl.query_cols_calls, tbl.set_cols_calls);

        /* 2a-2d. SIB-H17AE-19: nested SEH in free_fn during SEH unwind of GetProps/Acc/Copy/AddCols */
        MapiIPropDataVtbl dest_vtbl;
        memset(&dest_vtbl, 0, sizeof(dest_vtbl));
        dest_vtbl.SetProps = mock_dest_set_props;
        MockDestProp dest = { &dest_vtbl };

        for (int mode = 0; mode < 4; mode++) {
            g_mapi_alloc_calls = 0;
            g_mapi_alloc_throw_on = (mode == 1) ? 2 : 0;
            g_mapi_alloc_more_throw = (mode == 0) ? 1 : 0;
            g_tbl_set_cols_throw = (mode == 3) ? 1 : 0;
            g_mapi_free_calls = 0;
            g_mapi_free_check_susp = 0;
            MapiAtEndArg arg = { mode, prop, pAddCols, &tbl, &dest };
            HANDLE wt = CreateThread(NULL, 0, mapi_atend_worker, &arg, 0, NULL);
            CHECK(wt != NULL, "CreateThread mapi_atend_worker mode=%d", mode);
            if (wt) {
                CHECK(WaitForSingleObject(wt, 3000) == WAIT_OBJECT_0,
                      "mapi_atend_worker mode=%d timed out", mode);
                CloseHandle(wt);
            }
        }
        g_mapi_alloc_throw_on = 0; g_mapi_alloc_more_throw = 0; g_tbl_set_cols_throw = 0; g_mapi_free_check_susp = 0;

        /* 2e. SIB-H17AE-19: ListState TerminateThread inside GetPropList */
        g_mapi_list_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_mapi_list_block = 1;
        HANDLE lt = CreateThread(NULL, 0, mapi_list_worker, prop, 0, NULL);
        CHECK(lt != NULL, "CreateThread mapi_list_worker");
        if (lt) {
            CHECK(WaitForSingleObject(g_mapi_list_ready, 2000) == WAIT_OBJECT_0, "ListState worker ready");
            CHECK(TerminateThread(lt, 0) != 0, "TerminateThread ListState");
            WaitForSingleObject(lt, 2000);
            CloseHandle(lt);
        }
        g_mapi_list_block = 0;
        CloseHandle(g_mapi_list_ready);

        prop->lpVtbl->Release(prop);
    }

    /* 1c. MapiMemoryStream::CopyTo + WrapCompressedRTFStream guest-heap stream buffers */
    char tmpdir[MAX_PATH], tmpfile[MAX_PATH];
    GetTempPathA(sizeof(tmpdir), tmpdir);
    GetTempFileNameA(tmpdir, "map", 0, tmpfile);
    IStream *fstm = NULL;
    HRESULT hr = pOpenStm(NULL, NULL, 0x00000001u /* MAPI_MODIFY */ | 0x00000002u /* MAPI_CREATE */ | 0x00000010u /* SOF_UNIQUEFILENAME */, tmpfile, NULL, (void **)&fstm);
    if (SUCCEEDED(hr) && fstm) {
        ULONG wr = 0;
        const char msg[] = "mapi_copy_test";
        IStream_Write(fstm, msg, (ULONG)sizeof(msg), &wr);
        LARGE_INTEGER z = {{0}};
        IStream_Seek(fstm, z, STREAM_SEEK_SET, NULL);
        MockMapiStream dst = { &g_mms_vtbl, 0, 0, 0 };
        ULARGE_INTEGER cb; cb.QuadPart = sizeof(msg);
        hr = IStream_CopyTo(fstm, (IStream *)&dst, cb, NULL, NULL);
        CHECK(hr == S_OK && dst.write_calls == 1, "MapiMemoryStream::CopyTo hr=%#lx w=%d", (unsigned long)hr, dst.write_calls);
        IStream_Release(fstm);
    }
    DeleteFileA(tmpfile);

    MockMapiStream rsrc = { &g_mms_vtbl, 0, 0, 0 };
    IStream *uncomp = NULL;
    hr = pWrapRtf(&rsrc, 0, (void **)&uncomp);
    CHECK(hr == S_OK && rsrc.read_calls == 1 && uncomp != NULL,
          "WrapCompressedRTFStream hr=%#lx r=%d", (unsigned long)hr, rsrc.read_calls);
    if (uncomp) IStream_Release(uncomp);

    /* 1d. WrapCompressedRTFStream(MAPI_MODIFY) + Commit: flush_rtf_ctx hdr/newp/wr/data on guest heap */
    MockMapiStream wback = { &g_mms_vtbl, 0, 0, 0 };
    IStream *rw = NULL;
    hr = pWrapRtf(&wback, 1 /* MAPI_MODIFY */, (void **)&rw);
    CHECK(hr == S_OK && rw != NULL, "WrapCompressedRTFStream(MAPI_MODIFY) hr=%#lx", (unsigned long)hr);
    if (rw) {
        ULONG wr = 0;
        const char rtf[] = "{\\rtf1 test}";
        CHECK(IStream_Write(rw, rtf, (ULONG)(sizeof(rtf) - 1), &wr) == S_OK && wr == sizeof(rtf) - 1,
              "WrapCompressedRTFStream Write");
        hr = IStream_Commit(rw, 0);
        CHECK(hr == S_OK && wback.seek_calls == 1 && wback.write_calls == 2,
              "WrapCompressedRTFStream Commit hr=%#lx seek=%d write=%d",
              (unsigned long)hr, wback.seek_calls, wback.write_calls);
        IStream_Release(rw);
    }

    FreeLibrary(hm);
}

/* ============================================================================
 * 3. shdocvw.cpp (H17H-9): UrlSearchHookImpl::TranslateWithSearchContext
 * ============================================================================ */
static const GUID CLSID_URLSearchHook_t = { 0xcfbfae00, 0x17a6, 0x11d0, { 0x99, 0xcb, 0x00, 0xc0, 0x4f, 0xd6, 0x44, 0x97 } };
static const GUID IID_IURLSearchHook2_t = { 0x5ee44da4, 0x6d32, 0x46e3, { 0x86, 0xbc, 0x07, 0x54, 0x0d, 0xed, 0xd0, 0xe0 } };

typedef struct IURLSearchHook2Vtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Translate)(void *, LPWSTR, DWORD);
    HRESULT (WINAPI *TranslateWithSearchContext)(void *, LPWSTR, DWORD, void *);
} IURLSearchHook2Vtbl_t;
typedef struct { IURLSearchHook2Vtbl_t *lpVtbl; } IURLSearchHook2_t;

typedef struct MockSearchCtx {
    void *lpVtbl[6];
    int mode; /* 0=protect RO + return BSTR, 1=release hook + return E_FAIL, 2=return normal BSTR */
    void *ro_page;
    IURLSearchHook2_t *hook_to_release;
    int calls;
} MockSearchCtx;

static HRESULT WINAPI msc_qi(void *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI msc_ar(void *s) { (void)s; return 1; }
static HRESULT WINAPI msc_get_url(void *s, BSTR *pbstr)
{
    MockSearchCtx *c = (MockSearchCtx *)s;
    c->calls++;
    check_guest_heap(pbstr, "ISearchContext::GetSearchUrl pbstr");
    if (c->mode == 0) {
        DWORD oldp = 0;
        VirtualProtect(c->ro_page, 4096, PAGE_READONLY, &oldp);
        *pbstr = SysAllocString(L"https://ro.test/");
        return S_OK;
    } else if (c->mode == 1) {
        if (c->hook_to_release) {
            c->hook_to_release->lpVtbl->Release(c->hook_to_release);
            c->hook_to_release = NULL;
        }
        *pbstr = NULL;
        return E_FAIL;
    } else {
        *pbstr = SysAllocString(L"https://found.test/");
        return S_OK;
    }
}
static HRESULT WINAPI msc_stub(void *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }

static void test_shdocvw(void)
{
    g_step = "shdocvw";
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    HMODULE hs = LoadLibraryA("shdocvw.dll");
    CHECK(hs != NULL, "LoadLibraryA(shdocvw.dll)");
    if (!hs) { CoUninitialize(); return; }
    typedef HRESULT (WINAPI *pfn_DGCO)(REFCLSID, REFIID, void **);
    pfn_DGCO pDGCO = (pfn_DGCO)(void *)GetProcAddress(hs, "DllGetClassObject");
    CHECK(pDGCO != NULL, "shdocvw DllGetClassObject");
    if (!pDGCO) { FreeLibrary(hs); CoUninitialize(); return; }

    IClassFactory *cf = NULL;
    HRESULT hr = pDGCO(&CLSID_URLSearchHook_t, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "shdocvw DllGetClassObject(CLSID_URLSearchHook) hr=%#lx", (unsigned long)hr);
    if (cf) {
        void *msc_vtbl[6] = { (void *)msc_qi, (void *)msc_ar, (void *)msc_ar, (void *)msc_get_url, (void *)msc_stub, (void *)msc_stub };

        /* 3a. Post-AppCall PAGE_READONLY on lpwszSearchURL: must NOT crash and must return E_INVALIDARG */
        IURLSearchHook2_t *hook = NULL;
        hr = IClassFactory_CreateInstance(cf, NULL, &IID_IURLSearchHook2_t, (void **)&hook);
        CHECK(hr == S_OK && hook != NULL, "CreateInstance IURLSearchHook2 hr=%#lx", (unsigned long)hr);
        if (hook) {
            WCHAR *page = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(page != NULL, "VirtualAlloc page");
            if (page) {
                wcscpy(page, L"example.com");
                MockSearchCtx ctx;
                memset(&ctx, 0, sizeof(ctx));
                *(void **)&ctx = (void *)msc_vtbl;
                ctx.mode = 0;
                ctx.ro_page = page;
                hr = hook->lpVtbl->TranslateWithSearchContext(hook, page, 128, &ctx);
                CHECK(hr == E_INVALIDARG && ctx.calls == 1,
                      "TranslateWithSearchContext RO page hr=%#lx calls=%d (want E_INVALIDARG)",
                      (unsigned long)hr, ctx.calls);
                VirtualFree(page, 0, MEM_RELEASE);
            }

            /* 3c. Normal success */
            WCHAR buf[128] = L"example.com";
            MockSearchCtx ctx2;
            memset(&ctx2, 0, sizeof(ctx2));
            *(void **)&ctx2 = (void *)msc_vtbl;
            ctx2.mode = 2;
            hr = hook->lpVtbl->TranslateWithSearchContext(hook, buf, 128, &ctx2);
            CHECK(hr == S_OK && wcscmp(buf, L"https://found.test/") == 0,
                  "TranslateWithSearchContext normal hr=%#lx", (unsigned long)hr);

            /* 3b. SelfPin UAF: GetSearchUrl drops ONLY reference to hook, then falls back to Translate */
            wcscpy(buf, L"uaf.test");
            MockSearchCtx ctx3;
            memset(&ctx3, 0, sizeof(ctx3));
            *(void **)&ctx3 = (void *)msc_vtbl;
            ctx3.mode = 1;
            ctx3.hook_to_release = hook;
            hr = hook->lpVtbl->TranslateWithSearchContext(hook, buf, 128, &ctx3);
            CHECK(hr == S_OK && wcscmp(buf, L"http://uaf.test") == 0,
                  "TranslateWithSearchContext SelfPin fallback hr=%#lx", (unsigned long)hr);
            /* hook already released inside GetSearchUrl! */
        }
        IClassFactory_Release(cf);
    }
    FreeLibrary(hs);
    CoUninitialize();
}

/* ============================================================================
 * 4. ui_satellites.cpp (SIB-H17IB-8): Compstui + DCIBeginAccess guest heap
 * ============================================================================ */
struct psui_info_t {
    WORD cbSize;
    WORD Version;
    WORD Flags;
    WORD Reason;
    HANDLE hComPropSheet;
    LONG_PTR (WINAPI *pfnComPropSheet)(HANDLE, UINT, LPARAM, LPARAM);
    LPARAM lParamInit;
    ULONG_PTR UserData;
    ULONG_PTR Result;
};
struct dci_surface_t {
    DWORD dwSize, dwDCICaps, dwCompression, dwMask[3];
    DWORD dwWidth, dwHeight;
    LONG lStride;
    DWORD dwBitCount;
    ULONG_PTR dwOffSurface;
    WORD wSelSurface, wReserved;
    DWORD dwReserved1, dwReserved2, dwReserved3;
    int (WINAPI *BeginAccess)(void *, RECT *);
    void (WINAPI *EndAccess)(void *);
    void (WINAPI *DestroySurface)(void *);
};

static int g_cpsui_hdr_hits = 0;
static int g_cpsui_setres_hits = 0;
static DWORD *g_cpsui_res_page = NULL;
static int g_dci_hits = 0;

static LONG WINAPI cpsui_test_cb(struct psui_info_t *info, LPARAM lp)
{
    check_guest_heap(info, "compstui PROPSHEETUI_INFO");
    if (info->Reason == 0 /* INIT */) {
        info->pfnComPropSheet(info->hComPropSheet, 9 /* CPSFUNC_SET_RESULT */, 0, 1);
        return 1;
    }
    if (info->Reason == 3 /* SET_RESULT */) {
        g_cpsui_setres_hits++;
        check_guest_heap((const void *)lp, "compstui SETRESULT_INFO");
        return 1;
    }
    if (info->Reason == 1 /* GET_INFO_HEADER */) {
        g_cpsui_hdr_hits++;
        check_guest_heap((const void *)lp, "compstui PROPSHEETUI_INFO_HEADER");
        if (g_cpsui_res_page) {
            VirtualFree(g_cpsui_res_page, 0, MEM_RELEASE);
            g_cpsui_res_page = NULL;
        }
        return -1; /* abort cleanly without opening a UI dialog */
    }
    return 1;
}

static int WINAPI dci_begin_cb(void *pdci, RECT *rc)
{
    (void)pdci;
    g_dci_hits++;
    check_guest_heap(rc, "DCIBeginAccess RECT");
    CHECK(rc && rc->left == 1 && rc->top == 2 && rc->right == 11 && rc->bottom == 22,
          "DCIBeginAccess RECT values mismatch");
    return 0;
}

static void test_ui_satellites(void)
{
    g_step = "ui_satellites";
    HMODULE hcp = LoadLibraryA("compstui.dll");
    CHECK(hcp != NULL, "LoadLibraryA(compstui.dll)");
    if (hcp) {
        typedef LONG (WINAPI *pfn_CPSUIW)(HWND, void *, LPARAM, DWORD *);
        pfn_CPSUIW pW = (pfn_CPSUIW)(void *)GetProcAddress(hcp, "CommonPropertySheetUIW");
        CHECK(pW != NULL, "GetProcAddress CommonPropertySheetUIW");
        if (pW) {
            g_cpsui_res_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(g_cpsui_res_page != NULL, "VirtualAlloc pResult");
            LONG r = pW(NULL, (void *)cpsui_test_cb, 123, g_cpsui_res_page);
            CHECK(r == -1 && g_cpsui_setres_hits == 1 && g_cpsui_hdr_hits == 1,
                  "CommonPropertySheetUIW r=%ld setres=%d hdr=%d",
                  (long)r, g_cpsui_setres_hits, g_cpsui_hdr_hits);
            if (g_cpsui_res_page) { VirtualFree(g_cpsui_res_page, 0, MEM_RELEASE); g_cpsui_res_page = NULL; }
        }
        FreeLibrary(hcp);
    }

    HMODULE hdci = LoadLibraryA("dciman32.dll");
    CHECK(hdci != NULL, "LoadLibraryA(dciman32.dll)");
    if (hdci) {
        typedef int (WINAPI *pfn_DCIBeginAccess)(void *, int, int, int, int);
        pfn_DCIBeginAccess pBeg = (pfn_DCIBeginAccess)(void *)GetProcAddress(hdci, "DCIBeginAccess");
        CHECK(pBeg != NULL, "GetProcAddress DCIBeginAccess");
        if (pBeg) {
            struct dci_surface_t surf;
            memset(&surf, 0, sizeof(surf));
            surf.dwSize = sizeof(surf);
            surf.BeginAccess = dci_begin_cb;
            int r = pBeg(&surf, 1, 2, 10, 20);
            CHECK(r == 0 && g_dci_hits == 1, "DCIBeginAccess r=%d hits=%d", r, g_dci_hits);
        }
        FreeLibrary(hdci);
    }
}

/* ============================================================================
 * 5. p3_nobuiltin_a.cpp (SIB-H17AE-20 & SIB-H17IB-8): EfsClient*Raw + WDS
 * ============================================================================ */
typedef DWORD (WINAPI *pfn_fe_export_cb)(BYTE *, void *, ULONG);
typedef DWORD (WINAPI *pfn_fe_import_cb)(BYTE *, void *, ULONG *);
typedef DWORD (WINAPI *pfn_EfsOpen)(const WCHAR *, ULONG, void **);
typedef DWORD (WINAPI *pfn_EfsRead)(pfn_fe_export_cb, void *, void *);
typedef DWORD (WINAPI *pfn_EfsWrite)(pfn_fe_import_cb, void *, void *);
typedef void  (WINAPI *pfn_EfsClose)(void *);

static int g_efs_imp_calls = 0;
static int g_efs_exp_calls = 0;
static HANDLE g_efs_term_ready = NULL;
static BYTE *g_efs_ro_page = NULL;

static DWORD WINAPI efs_import_check_cb(BYTE *pb, void *ctx, ULONG *plen)
{
    int mode = *(int *)ctx;
    g_efs_imp_calls++;
    check_guest_heap(pb, "EfsClientWriteFileRaw pbData");
    check_in_guest_heap(plen, "EfsClientWriteFileRaw pulLength");
    if (mode == 1) RaiseException(0xE0001710u, 0, 0, NULL);
    if (g_efs_imp_calls == 1) {
        memcpy(pb, "EFS_TEST_DATA", 13);
        *plen = 13;
        return 0;
    }
    *plen = 0;
    return 0;
}

static DWORD WINAPI efs_export_cb(BYTE *pb, void *ctx, ULONG len)
{
    int mode = *(int *)ctx;
    (void)len;
    g_efs_exp_calls++;
    check_guest_heap(pb, "EfsClientReadFileRaw pbData");
    if (mode == 1) RaiseException(0xE0001711u, 0, 0, NULL);
    if (mode == 2) {
        SetEvent(g_efs_term_ready);
        Sleep(5000);
    }
    if (mode == 3) {
        DWORD oldp = 0;
        g_efs_ro_page = pb + 4096;
        VirtualProtect(g_efs_ro_page, 4096, PAGE_READONLY, &oldp);
        RaiseException(0xE0001713u, 0, 0, NULL);
    }
    return 0;
}

typedef struct {
    pfn_EfsRead pRead;
    pfn_EfsWrite pWrite;
    void *efs_ctx;
    int is_write;
    int mode;
} EfsSehArg;

static void efs_seh_fn(void *vp)
{
    EfsSehArg *a = (EfsSehArg *)vp;
    if (a->is_write) a->pWrite(efs_import_check_cb, &a->mode, a->efs_ctx);
    else a->pRead(efs_export_cb, &a->mode, a->efs_ctx);
}

static DWORD WINAPI efs_term_worker(void *vp)
{
    EfsSehArg *a = (EfsSehArg *)vp;
    a->pRead(efs_export_cb, &a->mode, a->efs_ctx);
    return 0;
}

static int g_wds_hits = 0;
static DWORD WINAPI wds_cb_check(DWORD grp, void *pData, void *ctx)
{
    (void)grp; (void)ctx;
    g_wds_hits++;
    check_guest_heap(pData, "WdsPublishImmediateEx pData");
    if (g_wds_hits == 2) RaiseException(0xE0001712u, 0, 0, NULL);
    return 77;
}

typedef struct {
    BOOL (WINAPI *pPub)(DWORD, const WCHAR *, const void *, DWORD, DWORD *);
    void *data;
    DWORD *res;
} WdsSehArg;

static void wds_seh_fn(void *vp)
{
    WdsSehArg *a = (WdsSehArg *)vp;
    a->pPub(1, L"H17MapiUiEvt", a->data, 0, a->res);
}

static void test_p3_nobuiltin_a(void)
{
    g_step = "p3_nobuiltin_a";
    HMODULE hfe = LoadLibraryA("feclient.dll");
    CHECK(hfe != NULL, "LoadLibraryA(feclient.dll)");
    if (hfe) {
        pfn_EfsOpen pOpen = (pfn_EfsOpen)(void *)GetProcAddress(hfe, "EfsClientOpenFileRaw");
        pfn_EfsRead pRead = (pfn_EfsRead)(void *)GetProcAddress(hfe, "EfsClientReadFileRaw");
        pfn_EfsWrite pWrite = (pfn_EfsWrite)(void *)GetProcAddress(hfe, "EfsClientWriteFileRaw");
        pfn_EfsClose pClose = (pfn_EfsClose)(void *)GetProcAddress(hfe, "EfsClientCloseFileRaw");
        CHECK(pOpen && pRead && pWrite && pClose, "feclient exports missing");
        if (pOpen && pRead && pWrite && pClose) {
            WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
            GetTempPathW(MAX_PATH, tdir);
            GetTempFileNameW(tdir, L"efs", 0, tfile);

            /* Write raw (checks pbData & pulLength are guest heap) */
            void *wctx = NULL;
            DWORD rc = pOpen(tfile, 1 /* CREATE_FOR_IMPORT */, &wctx);
            CHECK(rc == 0 && wctx != NULL, "EfsClientOpenFileRaw(import) rc=%lu", (unsigned long)rc);
            if (wctx) {
                int mode = 0;
                g_efs_imp_calls = 0;
                rc = pWrite(efs_import_check_cb, &mode, wctx);
                CHECK(rc == 0 && g_efs_imp_calls == 2, "EfsClientWriteFileRaw rc=%lu calls=%d", (unsigned long)rc, g_efs_imp_calls);

                /* Write raw SEH unwind */
                EfsSehArg warg = { pRead, pWrite, wctx, 1, 1 };
                struct seh_node sn = {0, 0};
                int caught = mapiui_seh_call(efs_seh_fn, &warg, &sn);
                CHECK(caught && sn.code == 0xE0001710u, "EfsClientWriteFileRaw SEH caught=%d", caught);
                check_current_thread_suspendable("SIB-H17AE-20 EfsWrite SEH");
                pClose(wctx);
            }

            /* Read raw SEH unwind + TerminateThread */
            void *rctx = NULL;
            rc = pOpen(tfile, 0 /* export */, &rctx);
            CHECK(rc == 0 && rctx != NULL, "EfsClientOpenFileRaw(export) rc=%lu", (unsigned long)rc);
            if (rctx) {
                EfsSehArg rarg = { pRead, pWrite, rctx, 0, 1 };
                struct seh_node sn = {0, 0};
                int caught = mapiui_seh_call(efs_seh_fn, &rarg, &sn);
                CHECK(caught && sn.code == 0xE0001711u, "EfsClientReadFileRaw SEH caught=%d", caught);
                check_current_thread_suspendable("SIB-H17AE-20 EfsRead SEH");

                /* Protected st->buf interior page before SEH unwind: tt_poke_zero must not crash */
                g_efs_ro_page = NULL;
                EfsSehArg parg = { pRead, pWrite, rctx, 0, 3 };
                struct seh_node snp = {0, 0};
                caught = mapiui_seh_call(efs_seh_fn, &parg, &snp);
                if (g_efs_ro_page) {
                    DWORD oldp = 0;
                    VirtualProtect(g_efs_ro_page, 4096, PAGE_READWRITE, &oldp);
                    g_efs_ro_page = NULL;
                }
                CHECK(caught && snp.code == 0xE0001713u, "EfsClientReadFileRaw protected-buf SEH caught=%d", caught);
                check_current_thread_suspendable("SIB-H17AE-20 EfsRead RO-buf SEH");

                g_efs_term_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
                EfsSehArg targ = { pRead, pWrite, rctx, 0, 2 };
                HANDLE wt = CreateThread(NULL, 0, efs_term_worker, &targ, 0, NULL);
                CHECK(wt != NULL, "CreateThread efs_term_worker");
                if (wt) {
                    CHECK(WaitForSingleObject(g_efs_term_ready, 2000) == WAIT_OBJECT_0, "EfsRead term ready");
                    CHECK(TerminateThread(wt, 0) != 0, "TerminateThread EfsRead");
                    WaitForSingleObject(wt, 2000);
                    CloseHandle(wt);
                }
                CloseHandle(g_efs_term_ready);
                pClose(rctx);
            }
            DeleteFileW(tfile);
        }
        FreeLibrary(hfe);
    }

    HMODULE hw = LoadLibraryA("wdscore.dll");
    CHECK(hw != NULL, "LoadLibraryA(wdscore.dll)");
    if (hw) {
        typedef ULONG_PTR (WINAPI *pfn_Sub)(DWORD, const WCHAR *, DWORD, void *, void *);
        typedef BOOL (WINAPI *pfn_Unsub)(ULONG_PTR);
        typedef BOOL (WINAPI *pfn_Pub)(DWORD, const WCHAR *, const void *, DWORD, DWORD *);
        typedef BOOL (WINAPI *pfn_InitU32)(void *, DWORD);
        pfn_Sub pSub = (pfn_Sub)(void *)GetProcAddress(hw, "WdsSubscribeEx");
        pfn_Unsub pUnsub = (pfn_Unsub)(void *)GetProcAddress(hw, "WdsUnsubscribe");
        pfn_Pub pPub = (pfn_Pub)(void *)GetProcAddress(hw, "WdsPublishImmediateEx");
        pfn_InitU32 pInit = (pfn_InitU32)(void *)GetProcAddress(hw, "WdsInitializeDataUInt32");
        CHECK(pSub && pUnsub && pPub && pInit, "wdscore exports missing");
        if (pSub && pUnsub && pPub && pInit) {
            BYTE wd[64];
            memset(wd, 0, sizeof(wd));
            CHECK(pInit(wd, 99) != 0, "WdsInitializeDataUInt32");
            ULONG_PTR ck = pSub(1, L"H17MapiUiEvt", 0, (void *)wds_cb_check, NULL);
            CHECK(ck != 0, "WdsSubscribeEx");
            DWORD res = 0;
            g_wds_hits = 0;
            CHECK(pPub(1, L"H17MapiUiEvt", wd, 0, &res) && res == 77, "WdsPublishImmediateEx normal");
            WdsSehArg wa = { pPub, wd, &res };
            struct seh_node sn = {0, 0};
            int caught = mapiui_seh_call(wds_seh_fn, &wa, &sn);
            CHECK(caught && sn.code == 0xE0001712u, "WdsPublishImmediateEx SEH caught=%d", caught);
            check_current_thread_suspendable("SIB-H17IB-8 WDS SEH");
            pUnsub(ck);
        }
        FreeLibrary(hw);
    }
}

int main(void)
{
    test_mapi32();
    test_ui_satellites();
    test_p3_nobuiltin_a();
    test_shdocvw();
    if (g_fails == 0) {
        printf("TEST_H17_MAPIUI_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    printf("TEST_H17_MAPIUI_1440 FAILED (%d failures)\n", g_fails);
    fflush(stdout);
    return 1;
}
