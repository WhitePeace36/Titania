/* Regression test for Hunt-10 Wave 2B (H10U-3, H10U-7, H10U-12, H10U-13, H10U-15):
 *   - H10U-3  (richedit.cpp): probe REOBJECT/COM pointers/slots, AppCall, e->dead leak guards
 *   - H10U-7  (comctl32.cpp): ImageList stream slot probes/AppCall/UnwindUndo, MRU cmp_fn probes/AppCall/UnwindUndo, td_notify probe/AppCall
 *   - H10U-12 (treeview.cpp, listview.cpp): sort comparator probes + AppCall
 *   - H10U-13 (comctl32.cpp): il_read_dib nothrow allocation + unwind cleanup
 *   - H10U-15 (comctl32.cpp): DTM_SETFORMATA CP_ACP conversion + page-wise probes */
#define _WIN32_WINNT 0x0602
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <richedit.h>
#include <richole.h>
#include <ole2.h>
#include <commoncontrols.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0144001u

/* ---- Dual-arch SEH helper ---- */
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

static void *g_noaccess;
static void *g_readonly;

/* ==================================================================
 * H10U-3: RichEdit OLE probing, AppCall, and dead-control leak guards
 * ================================================================== */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG releases;
    HWND kill_hwnd;
    int throw_on_addref;
    int throw_on_qio;
    int throw_on_gcd;
} MockReCb;

static HRESULT WINAPI mcb_qi(void *self, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = self;
    ((MockReCb *)self)->refs++;
    return S_OK;
}
static ULONG WINAPI mcb_addref(void *self)
{
    MockReCb *m = (MockReCb *)self;
    LONG r = ++m->refs;
    if (m->kill_hwnd) {
        HWND h = m->kill_hwnd;
        m->kill_hwnd = NULL;
        DestroyWindow(h);
    }
    if (m->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)r;
}
static ULONG WINAPI mcb_release(void *self)
{
    MockReCb *m = (MockReCb *)self;
    m->releases++;
    return (ULONG)--m->refs;
}
static HRESULT WINAPI mcb_notimpl(void *self, ...) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI mcb_qio(void *self, const CLSID *c, IStorage *s, LONG cp)
{
    (void)c; (void)s; (void)cp;
    MockReCb *m = (MockReCb *)self;
    if (m->throw_on_qio) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mcb_gcd(void *self, CHARRANGE *cr, DWORD reco, IDataObject **out)
{
    (void)cr; (void)reco;
    MockReCb *m = (MockReCb *)self;
    if (m->throw_on_gcd) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (out) *out = NULL;
    return E_NOTIMPL;
}

typedef struct {
    const void *lpVtbl;
    LONG refs;
    LONG releases;
    int throw_on_addref;
    void *oo_iface;
} MockOleObj;

static HRESULT WINAPI moo_qi(void *self, REFIID iid, void **out)
{
    MockOleObj *m = (MockOleObj *)self;
    if (!out) return E_POINTER;
    if (iid && (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IOleObject))) {
        *out = m->oo_iface ? m->oo_iface : self;
        m->refs++;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI moo_addref(void *self)
{
    MockOleObj *m = (MockOleObj *)self;
    if (m->throw_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)++m->refs;
}
static ULONG WINAPI moo_release(void *self)
{
    MockOleObj *m = (MockOleObj *)self;
    m->releases++;
    return (ULONG)--m->refs;
}
static HRESULT WINAPI moo_throw_getextent(void *self, DWORD aspect, SIZEL *sz)
{
    (void)self; (void)aspect; (void)sz;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

struct re_seh_ctx {
    IRichEditOle *ole;
    REOBJECT *reo;
    int op; /* 0 = InsertObject, 1 = GetClipboardData */
};
static void re_seh_fn(void *arg)
{
    struct re_seh_ctx *c = (struct re_seh_ctx *)arg;
    if (c->op == 0) {
        c->ole->lpVtbl->InsertObject(c->ole, c->reo);
    } else {
        IDataObject *dobj = NULL;
        c->ole->lpVtbl->GetClipboardData(c->ole, NULL, RECO_COPY, &dobj);
        if (dobj) dobj->lpVtbl->Release(dobj);
    }
}

static void test_h10u3_richedit(void)
{
    HMODULE hm = LoadLibraryA("riched20.dll");
    CHECK(hm != NULL, "LoadLibrary(riched20.dll)");
    if (!hm) return;

    HWND hw = CreateWindowExW(0, L"RichEdit20W", L"hello", WS_CHILD | ES_MULTILINE,
                              0, 0, 200, 100, GetDesktopWindow(), NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindow RichEdit20W");
    if (!hw) { FreeLibrary(hm); return; }

    IRichEditOle *ole = NULL;
    CHECK(SendMessageW(hw, EM_GETOLEINTERFACE, 0, (LPARAM)&ole) && ole != NULL, "EM_GETOLEINTERFACE");
    if (ole) {
        /* 1. Unprobed REOBJECT *p in GetObject / InsertObject */
        CHECK(ole->lpVtbl->GetObject(ole, 0, (REOBJECT *)g_noaccess, REO_GETOBJ_ALL_INTERFACES) == E_INVALIDARG,
              "GetObject(noaccess) -> E_INVALIDARG");
        CHECK(ole->lpVtbl->GetObject(ole, 0, (REOBJECT *)g_readonly, REO_GETOBJ_ALL_INTERFACES) == E_INVALIDARG,
              "GetObject(readonly) -> E_INVALIDARG");
        CHECK(ole->lpVtbl->InsertObject(ole, (REOBJECT *)g_noaccess) == E_INVALIDARG,
              "InsertObject(noaccess) -> E_INVALIDARG");

        /* 2. Unprobed EM_SETOLECALLBACK */
        CHECK(SendMessageW(hw, EM_SETOLECALLBACK, 0, (LPARAM)g_noaccess) == FALSE,
              "EM_SETOLECALLBACK(noaccess) -> FALSE");
        struct { const void *vt; } bad_vt = { g_noaccess };
        CHECK(SendMessageW(hw, EM_SETOLECALLBACK, 0, (LPARAM)&bad_vt) == FALSE,
              "EM_SETOLECALLBACK(bad vtbl) -> FALSE");
        void *bad_addref_vt[3] = { (void *)mcb_qi, g_noaccess, (void *)mcb_release };
        struct { void *vt; } bad_addref_obj = { bad_addref_vt };
        CHECK(SendMessageW(hw, EM_SETOLECALLBACK, 0, (LPARAM)&bad_addref_obj) == FALSE,
              "EM_SETOLECALLBACK(bad AddRef slot) -> FALSE");

        /* 3. Dead-control leak in EM_SETOLECALLBACK when AddRef destroys hwnd */
        void *valid_cb_vt[13];
        for (int i = 0; i < 13; i++) valid_cb_vt[i] = (void *)mcb_notimpl;
        valid_cb_vt[0] = (void *)mcb_qi;
        valid_cb_vt[1] = (void *)mcb_addref;
        valid_cb_vt[2] = (void *)mcb_release;
        valid_cb_vt[6] = (void *)mcb_qio;
        valid_cb_vt[10] = (void *)mcb_gcd;

        MockReCb kill_cb = { valid_cb_vt, 1, 0, hw, 0, 0, 0 };
        LRESULT r = SendMessageW(hw, EM_SETOLECALLBACK, 0, (LPARAM)&kill_cb);
        CHECK(r == FALSE, "EM_SETOLECALLBACK destroying control -> FALSE (got %ld)", (long)r);
        CHECK(kill_cb.refs == 1 && kill_cb.releases == 1,
              "EM_SETOLECALLBACK dead-control must release n (refs=%ld rel=%ld)", kill_cb.refs, kill_cb.releases);
        ole->lpVtbl->Release(ole);
    }

    /* Fresh RichEdit for COM slot probing + AppCall SEH tests */
    HWND hw2 = CreateWindowExW(0, L"RichEdit20W", L"abc", WS_CHILD | ES_MULTILINE,
                               0, 0, 200, 100, GetDesktopWindow(), NULL, NULL, NULL);
    CHECK(hw2 != NULL, "CreateWindow RichEdit20W #2");
    IRichEditOle *ole2 = NULL;
    if (hw2 && SendMessageW(hw2, EM_GETOLEINTERFACE, 0, (LPARAM)&ole2) && ole2) {
        /* Bad poleobj vtbl -> E_INVALIDARG */
        struct { const void *vt; } bad_po = { g_noaccess };
        REOBJECT reo;
        memset(&reo, 0, sizeof(reo));
        reo.cbStruct = sizeof(reo);
        reo.cp = 0;
        reo.poleobj = (IOleObject *)&bad_po;
        reo.dvaspect = DVASPECT_CONTENT;
        CHECK(ole2->lpVtbl->InsertObject(ole2, &reo) == E_INVALIDARG,
              "InsertObject(bad poleobj) -> E_INVALIDARG");

        /* Valid IUnknown + bad IOleObject::GetExtent slot 18 -> must not crash and must release oo */
        void *bad_ext_vt[19];
        memset(bad_ext_vt, 0, sizeof(bad_ext_vt));
        bad_ext_vt[0] = (void *)moo_qi;
        bad_ext_vt[1] = (void *)moo_addref;
        bad_ext_vt[2] = (void *)moo_release;
        bad_ext_vt[18] = g_noaccess;
        MockOleObj mo = { bad_ext_vt, 1, 0, 0, NULL };
        memset(&reo, 0, sizeof(reo));
        reo.cbStruct = sizeof(reo);
        reo.cp = 0;
        reo.poleobj = (IOleObject *)&mo;
        reo.dvaspect = DVASPECT_CONTENT;
        CHECK(ole2->lpVtbl->InsertObject(ole2, &reo) == S_OK, "InsertObject(bad GetExtent slot) S_OK");
        CHECK(mo.refs == 2 && mo.releases == 1, "oo released after bad GetExtent (refs=%ld rel=%ld)", mo.refs, mo.releases);

        /* Bad QueryInsertObject slot 6 & GetClipboardData slot 10 on ole_cb */
        void *bad_slot_vt[13];
        for (int i = 0; i < 13; i++) bad_slot_vt[i] = (void *)mcb_notimpl;
        bad_slot_vt[0] = (void *)mcb_qi;
        bad_slot_vt[1] = (void *)mcb_addref;
        bad_slot_vt[2] = (void *)mcb_release;
        bad_slot_vt[6] = g_noaccess;
        bad_slot_vt[10] = g_noaccess;
        MockReCb bad_cb = { bad_slot_vt, 1, 0, NULL, 0, 0, 0 };
        CHECK(SendMessageW(hw2, EM_SETOLECALLBACK, 0, (LPARAM)&bad_cb) == TRUE, "EM_SETOLECALLBACK(bad_cb)");
        memset(&reo, 0, sizeof(reo));
        reo.cbStruct = sizeof(reo);
        reo.cp = 0;
        reo.dvaspect = DVASPECT_CONTENT;
        CHECK(ole2->lpVtbl->InsertObject(ole2, &reo) == E_INVALIDARG,
              "InsertObject(bad QueryInsertObject slot) -> E_INVALIDARG");
        IDataObject *dobj = NULL;
        CHECK(ole2->lpVtbl->GetClipboardData(ole2, NULL, RECO_COPY, &dobj) == E_INVALIDARG,
              "GetClipboardData(bad slot 10) -> E_INVALIDARG");

        /* AppCall SEH propagation from QueryInsertObject, GetClipboardData, and poleobj->AddRef */
        void *good_vt[13];
        for (int i = 0; i < 13; i++) good_vt[i] = (void *)mcb_notimpl;
        good_vt[0] = (void *)mcb_qi;
        good_vt[1] = (void *)mcb_addref;
        good_vt[2] = (void *)mcb_release;
        good_vt[6] = (void *)mcb_qio;
        good_vt[10] = (void *)mcb_gcd;
        MockReCb seh_cb = { good_vt, 1, 0, NULL, 0, 1, 0 };
        CHECK(SendMessageW(hw2, EM_SETOLECALLBACK, 0, (LPARAM)&seh_cb) == TRUE, "EM_SETOLECALLBACK(seh_cb)");
        CHECK(bad_cb.refs == 1, "bad_cb released on replace");

        struct re_seh_ctx ctx = { ole2, &reo, 0 };
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(re_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "QueryInsertObject SEH caught via AppCall (code=0x%lx)", (unsigned long)sn.code);

        seh_cb.throw_on_qio = 0;
        seh_cb.throw_on_gcd = 1;
        ctx.op = 1;
        sn.asked = 0; sn.code = 0;
        CHECK(seh_call(re_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "GetClipboardData SEH caught via AppCall (code=0x%lx)", (unsigned long)sn.code);

        seh_cb.throw_on_gcd = 0;
        MockOleObj throw_mo = { bad_ext_vt, 1, 0, 1, NULL };
        memset(&reo, 0, sizeof(reo));
        reo.cbStruct = sizeof(reo);
        reo.cp = 0;
        reo.poleobj = (IOleObject *)&throw_mo;
        reo.dvaspect = DVASPECT_CONTENT;
        ctx.op = 0;
        sn.asked = 0; sn.code = 0;
        CHECK(seh_call(re_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "poleobj->AddRef SEH caught via AppCall (code=0x%lx)", (unsigned long)sn.code);

        /* Review fix: SEH in oo->GetExtent must unwind both oo and item.poleobj (refs==1) */
        void *throw_ext_vt[19];
        memset(throw_ext_vt, 0, sizeof(throw_ext_vt));
        throw_ext_vt[0] = (void *)moo_qi;
        throw_ext_vt[1] = (void *)moo_addref;
        throw_ext_vt[2] = (void *)moo_release;
        throw_ext_vt[18] = (void *)moo_throw_getextent;
        MockOleObj ext_mo = { throw_ext_vt, 1, 0, 0, NULL };
        memset(&reo, 0, sizeof(reo));
        reo.cbStruct = sizeof(reo);
        reo.cp = 0;
        reo.poleobj = (IOleObject *)&ext_mo;
        reo.dvaspect = DVASPECT_CONTENT;
        ctx.op = 0;
        sn.asked = 0; sn.code = 0;
        CHECK(seh_call(re_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "oo->GetExtent SEH caught via AppCall (code=0x%lx)", (unsigned long)sn.code);
        CHECK(ext_mo.refs == 1 && ext_mo.releases == 2,
              "oo->GetExtent SEH must release both oo and item.poleobj (refs=%ld rel=%ld)",
              ext_mo.refs, ext_mo.releases);

        /* Review fix: SEH in pstg->AddRef must unwind already-acquired item.poleobj (refs==1) */
        MockOleObj ok_po = { bad_ext_vt, 1, 0, 0, NULL };
        MockOleObj throw_stg = { bad_ext_vt, 1, 0, 1, NULL };
        memset(&reo, 0, sizeof(reo));
        reo.cbStruct = sizeof(reo);
        reo.cp = 0;
        reo.poleobj = (IOleObject *)&ok_po;
        reo.pstg = (IStorage *)&throw_stg;
        reo.sizel.cx = 100; reo.sizel.cy = 100;
        reo.dvaspect = DVASPECT_CONTENT;
        ctx.op = 0;
        sn.asked = 0; sn.code = 0;
        CHECK(seh_call(re_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "pstg->AddRef SEH caught via AppCall (code=0x%lx)", (unsigned long)sn.code);
        CHECK(ok_po.refs == 1 && ok_po.releases == 1,
              "pstg->AddRef SEH must release item.poleobj (refs=%ld rel=%ld)",
              ok_po.refs, ok_po.releases);

        ole2->lpVtbl->Release(ole2);
        DestroyWindow(hw2);
        CHECK(seh_cb.refs == 1, "seh_cb released on DestroyWindow (refs=%ld)", seh_cb.refs);
        CHECK(mo.refs == 1, "mo released on DestroyWindow (refs=%ld)", mo.refs);
    } else if (hw2) {
        DestroyWindow(hw2);
    }
    FreeLibrary(hm);
}

/* ==================================================================
 * H10U-7 & H10U-13: ImageList streams, MRU, and TaskDialogIndirect
 * ================================================================== */
static const GUID MY_IID_IImageList  = { 0x46EB5926, 0x582E, 0x4017, { 0x9F, 0xDF, 0xE8, 0x99, 0x8D, 0xAA, 0x09, 0x50 } };
static const GUID MY_IID_IImageList2 = { 0x192B9D83, 0x50FC, 0x457B, { 0x90, 0xA0, 0x2B, 0x82, 0xA8, 0xB5, 0xDA, 0xE1 } };

typedef HRESULT (WINAPI *pfn_ImageList_WriteEx)(HIMAGELIST, DWORD, IStream *);
typedef HRESULT (WINAPI *pfn_ImageList_ReadEx)(DWORD, IStream *, REFIID, void **);
typedef HRESULT (WINAPI *pfn_HIMLToIImageList)(HIMAGELIST, REFIID, void **);

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG releases;
} TrackUnk;
static HRESULT WINAPI tunk_qi(IUnknown *s, REFIID i, void **o) { (void)i; *o = s; ((TrackUnk *)s)->refs++; return S_OK; }
static ULONG WINAPI tunk_addref(IUnknown *s) { return (ULONG)++((TrackUnk *)s)->refs; }
static ULONG WINAPI tunk_release(IUnknown *s) { TrackUnk *t = (TrackUnk *)s; t->releases++; return (ULONG)--t->refs; }
static const IUnknownVtbl g_tunk_vtbl = { tunk_qi, tunk_addref, tunk_release };

typedef struct {
    const IStreamVtbl *lpVtbl;
    BYTE *buf;
    ULONG len;
    ULONG cap;
    ULONG pos;
    HIMAGELIST kill_on_write;
    int throw_mode;   /* 0=none, 1=SEH, 2=longjmp, 3=E_FAIL */
    ULONG trigger_at; /* trigger when pos >= trigger_at (or write count >= trigger_at) */
    ULONG calls;
    jmp_buf *jb;
} MemStream;

static HRESULT WINAPI mstm_qi(IStream *s, REFIID i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG WINAPI mstm_ref(IStream *s) { (void)s; return 2; }
static HRESULT WINAPI mstm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemStream *m = (MemStream *)s;
    m->calls++;
    if (m->throw_mode && m->pos >= m->trigger_at) {
        if (m->throw_mode == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        if (m->throw_mode == 2 && m->jb) longjmp(*m->jb, 1);
        if (m->throw_mode == 3) return E_FAIL;
    }
    ULONG avail = m->pos < m->len ? m->len - m->pos : 0;
    ULONG n = cb < avail ? cb : avail;
    if (n) memcpy(pv, m->buf + m->pos, n);
    m->pos += n;
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI mstm_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    MemStream *m = (MemStream *)s;
    m->calls++;
    if (m->kill_on_write) {
        HIMAGELIST h = m->kill_on_write;
        m->kill_on_write = NULL;
        ImageList_Destroy(h);
    }
    if (m->throw_mode && m->calls >= m->trigger_at) {
        if (m->throw_mode == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        if (m->throw_mode == 2 && m->jb) longjmp(*m->jb, 1);
        if (m->throw_mode == 3) return E_FAIL;
    }
    if (m->pos + cb > m->cap) {
        ULONG ncap = (m->pos + cb) * 2 + 256;
        BYTE *nb = (BYTE *)realloc(m->buf, ncap);
        if (!nb) return E_OUTOFMEMORY;
        m->buf = nb;
        m->cap = ncap;
    }
    memcpy(m->buf + m->pos, pv, cb);
    m->pos += cb;
    if (m->pos > m->len) m->len = m->pos;
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static IStreamVtbl g_mstm_vtbl;

struct il_seh_ctx {
    pfn_ImageList_WriteEx pWriteEx;
    pfn_ImageList_ReadEx pReadEx;
    HIMAGELIST himl;
    IStream *stm;
    int is_read;
};
static void il_seh_fn(void *arg)
{
    struct il_seh_ctx *c = (struct il_seh_ctx *)arg;
    if (!c->is_read) {
        c->pWriteEx(c->himl, ILP_NORMAL, c->stm);
    } else {
        void *out = NULL;
        c->pReadEx(ILP_NORMAL, c->stm, &MY_IID_IImageList, &out);
        if (out) ((IUnknown *)out)->lpVtbl->Release((IUnknown *)out);
    }
}

/* MRU types */
typedef struct {
    DWORD cbSize;
    UINT uMax;
    UINT fFlags;
    HKEY hKey;
    LPCWSTR lpszSubKey;
    void *lpfnCompare;
} MRUINFOW_;
typedef HANDLE (WINAPI *pfn_CreateMRUListW)(const MRUINFOW_ *);
typedef void (WINAPI *pfn_FreeMRUList)(HANDLE);
typedef int (WINAPI *pfn_AddMRUStringW)(HANDLE, LPCWSTR);
typedef int (WINAPI *pfn_FindMRUStringW)(HANDLE, LPCWSTR, int *);
typedef int (WINAPI *pfn_AddMRUData)(HANDLE, const void *, UINT);
typedef int (WINAPI *pfn_FindMRUData)(HANDLE, const void *, UINT, int *);

static int WINAPI mru_throw_cmpw(LPCWSTR a, LPCWSTR b)
{
    (void)a; (void)b;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}
static int WINAPI mru_throw_cmpb(const void *a, const void *b, UINT cb)
{
    (void)a; (void)b; (void)cb;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}
struct mru_seh_ctx {
    HANDLE h;
    pfn_FindMRUStringW pFindW;
    pfn_AddMRUData pAddD;
    pfn_FindMRUData pFindD;
    int op;
};
static void mru_seh_fn(void *arg)
{
    struct mru_seh_ctx *c = (struct mru_seh_ctx *)arg;
    static const BYTE payload[64] = { 1, 2, 3, 4 };
    if (c->op == 0) c->pFindW(c->h, L"two", NULL);
    else if (c->op == 1) c->pAddD(c->h, payload, sizeof(payload));
    else c->pFindD(c->h, payload, sizeof(payload), NULL);
}

/* TaskDialogIndirect CBT auto-closer */
static HHOOK g_cbt_hook;
static volatile int g_cbt_closed;
static LRESULT CALLBACK td_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_ACTIVATE && !g_cbt_closed) {
        g_cbt_closed = 1;
        PostMessageW((HWND)wp, WM_USER + 102 /* TDM_CLICK_BUTTON */, IDOK, 0);
    }
    return CallNextHookEx(g_cbt_hook, code, wp, lp);
}
static volatile int g_td_created;
static HRESULT CALLBACK td_ok_cb(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, LONG_PTR ref)
{
    (void)wp; (void)lp; (void)ref;
    if (msg == TDN_CREATED) {
        g_td_created = 1;
        SendMessageW(hwnd, WM_USER + 102 /* TDM_CLICK_BUTTON */, IDOK, 0);
    }
    return S_OK;
}

static HANDLE push_cc6_actctx(char *path_out, ULONG_PTR *cookie_out)
{
    static const char xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\n"
        "<assemblyIdentity type=\"win32\" name=\"Titania.H10W2B.CC6\" version=\"1.0.0.0\" processorArchitecture=\"*\"/>\n"
        "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>\n";
    char td[MAX_PATH];
    GetTempPathA(MAX_PATH, td);
    snprintf(path_out, MAX_PATH + 32, "%sh10_w2b_cc6_%lu.manifest", td, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(path_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, xml, (DWORD)(sizeof(xml) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    ACTCTXA act = { sizeof(act) };
    act.lpSource = path_out;
    HANDLE hctx = CreateActCtxA(&act);
    if (hctx != INVALID_HANDLE_VALUE) ActivateActCtx(hctx, cookie_out);
    return hctx;
}

static void test_h10u7_and_h10u13(HMODULE cc6)
{
    g_mstm_vtbl.QueryInterface = mstm_qi;
    g_mstm_vtbl.AddRef = mstm_ref;
    g_mstm_vtbl.Release = mstm_ref;
    g_mstm_vtbl.Read = mstm_read;
    g_mstm_vtbl.Write = mstm_write;

    pfn_ImageList_WriteEx pWriteEx = (pfn_ImageList_WriteEx)GetProcAddress(cc6, "ImageList_WriteEx");
    pfn_ImageList_ReadEx pReadEx = (pfn_ImageList_ReadEx)GetProcAddress(cc6, "ImageList_ReadEx");
    pfn_HIMLToIImageList pToIml = (pfn_HIMLToIImageList)GetProcAddress(cc6, "HIMAGELIST_QueryInterface");
    CHECK(pWriteEx && pReadEx && pToIml, "ImageList_WriteEx/ReadEx/QI resolved");
    if (pWriteEx && pReadEx && pToIml) {
        /* 1. Unprobed Write/Read vtable target pointers */
        IStreamVtbl bad_w_vt = g_mstm_vtbl;
        bad_w_vt.Write = (HRESULT (WINAPI *)(IStream *, const void *, ULONG, ULONG *))g_noaccess;
        IStreamVtbl bad_r_vt = g_mstm_vtbl;
        bad_r_vt.Read = (HRESULT (WINAPI *)(IStream *, void *, ULONG, ULONG *))g_noaccess;
        MemStream bad_w = { &bad_w_vt, NULL, 0, 0, 0, NULL, 0, 0, 0, NULL };
        MemStream bad_r = { &bad_r_vt, NULL, 0, 0, 0, NULL, 0, 0, 0, NULL };

        HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
        ImageList_ReplaceIcon(il, -1, LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION));
        CHECK(pWriteEx(il, ILP_NORMAL, (IStream *)&bad_w) == E_INVALIDARG,
              "ImageList_WriteEx(unreadable Write fn) -> E_INVALIDARG");
        void *rd_out = NULL;
        CHECK(pReadEx(ILP_NORMAL, (IStream *)&bad_r, &MY_IID_IImageList, &rd_out) == E_INVALIDARG,
              "ImageList_ReadEx(unreadable Read fn) -> E_INVALIDARG");

        /* Serialize a valid masked ILP_NORMAL stream for read tests below */
        MemStream good = { &g_mstm_vtbl, NULL, 0, 0, 0, NULL, 0, 0, 0, NULL };
        CHECK(pWriteEx(il, ILP_NORMAL, (IStream *)&good) == S_OK && good.len > 64, "valid WriteEx");
        ImageList_Destroy(il);

        /* 2. ImageList_WriteEx SEH + longjmp unwind: keep + color_dib + mask_dib must NOT leak */
        for (int mode = 1; mode <= 2; mode++) {
            DWORD gdi0 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
            HIMAGELIST il2 = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 2, 2);
            ImageList_ReplaceIcon(il2, -1, LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION));
            TrackUnk cb = { &g_tunk_vtbl, 1, 0 };
            IImageList2 *iml = NULL;
            if (pToIml(il2, &MY_IID_IImageList2, (void **)&iml) == S_OK && iml) {
                IImageList2_SetCallback(iml, (IUnknown *)&cb);
                IImageList2_Release(iml);
            }
            CHECK(cb.refs == 2, "iml callback retained (mode=%d)", mode);

            jmp_buf jb;
            MemStream wst = { &g_mstm_vtbl, NULL, 0, 0, 0, il2, mode, 1, 0, &jb };
            if (mode == 1) {
                struct il_seh_ctx ctx = { pWriteEx, pReadEx, il2, (IStream *)&wst, 0 };
                struct seh_node sn = { 0, 0 };
                CHECK(seh_call(il_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
                      "WriteEx SEH caught via AppCall");
            } else {
                if (!setjmp(jb)) pWriteEx(il2, ILP_NORMAL, (IStream *)&wst);
            }
            /* Trigger any deferred longjmp undo cleanup via another harmless call */
            free(wst.buf);
            DWORD gdi1 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
            CHECK(cb.refs == 1 && cb.releases == 1,
                  "WriteEx unwind (mode=%d) must release keep (refs=%ld rel=%ld)", mode, cb.refs, cb.releases);
            CHECK(gdi1 == gdi0, "WriteEx unwind (mode=%d) leaked GDI objects (%lu -> %lu)",
                  mode, (unsigned long)gdi0, (unsigned long)gdi1);
        }

        /* 3. ImageList_ReadEx SEH + longjmp unwind after color_dib & mask_dib allocated */
        for (int stage = 0; stage < 2; stage++) {
            DWORD gdi0 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
            /* stage 0: fail inside mask DIB read (~60% of stream); stage 1: fail at v6 ext (last 26 bytes) */
            ULONG trig = (stage == 0) ? (good.len / 2) : (good.len - 26);
            MemStream rst = { &g_mstm_vtbl, good.buf, good.len, good.cap, 0, NULL, 1, trig, 0, NULL };
            struct il_seh_ctx ctx = { pWriteEx, pReadEx, NULL, (IStream *)&rst, 1 };
            struct seh_node sn = { 0, 0 };
            CHECK(seh_call(il_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
                  "ReadEx SEH stage=%d caught via AppCall", stage);
            DWORD gdi1 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
            CHECK(gdi1 == gdi0, "ReadEx unwind stage=%d leaked GDI objects (%lu -> %lu)",
                  stage, (unsigned long)gdi0, (unsigned long)gdi1);
        }

        /* 4. H10U-13: 64 MiB DIB in il_read_dib (nothrow alloc + SEH unwind no leak) */
        {
            #pragma pack(push, 1)
            struct {
                uint16_t magic, ver, count, max_count, grow, cx, cy;
                uint32_t bk;
                uint16_t flags;
                int16_t overlay[4];
                uint16_t bfType;
                uint32_t bfSize;
                uint16_t bfRes1, bfRes2;
                uint32_t bfOffBits;
                uint32_t biSize;
                int32_t biWidth, biHeight;
                uint16_t biPlanes, biBitCount;
                uint32_t biCompression, biSizeImage;
                int32_t biXPels, biYPels;
                uint32_t biClrUsed, biClrImp;
                uint8_t pad[32];
            } big_hdr;
            #pragma pack(pop)
            memset(&big_hdr, 0, sizeof(big_hdr));
            big_hdr.magic = 0x4C49u;
            big_hdr.ver = 0x0101u;
            big_hdr.count = 1;
            big_hdr.max_count = 4;
            big_hdr.grow = 4;
            big_hdr.cx = 16;
            big_hdr.cy = 16;
            big_hdr.bfType = 0x4D42u;
            big_hdr.bfOffBits = 14 + 40 + 32; /* exercises pad skip loop too */
            big_hdr.biSize = 40;
            big_hdr.biWidth = 4096;
            big_hdr.biHeight = -4096; /* 4096*4096*4 = 64 MiB */
            big_hdr.biPlanes = 1;
            big_hdr.biBitCount = 32;

            MemStream big_fail = { &g_mstm_vtbl, (BYTE *)&big_hdr, sizeof(big_hdr), sizeof(big_hdr), 0,
                                   NULL, 3, sizeof(big_hdr), 0, NULL };
            void *out = NULL;
            HRESULT hr = pReadEx(ILP_DOWNLEVEL, (IStream *)&big_fail, &MY_IID_IImageList, &out);
            CHECK(hr == E_FAIL || hr == E_OUTOFMEMORY, "64 MiB DIB stream returns E_FAIL/E_OUTOFMEMORY (hr=0x%08lx)",
                  (unsigned long)hr);

            /* Also exercise SEH unwind inside 64 MiB raw pixel read */
            MemStream big_seh = { &g_mstm_vtbl, (BYTE *)&big_hdr, sizeof(big_hdr), sizeof(big_hdr), 0,
                                  NULL, 1, sizeof(big_hdr), 0, NULL };
            struct il_seh_ctx ctx = { pWriteEx, pReadEx, NULL, (IStream *)&big_seh, 1 };
            struct seh_node sn = { 0, 0 };
            CHECK(seh_call(il_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
                  "64 MiB DIB SEH unwind caught cleanly");
        }
        free(good.buf);
    }

    /* 5. MRU unprobed cmp_fn + AppCall + UnwindUndo */
    pfn_CreateMRUListW pCreateW = (pfn_CreateMRUListW)GetProcAddress(cc6, (LPCSTR)400);
    pfn_FreeMRUList pFree = (pfn_FreeMRUList)GetProcAddress(cc6, (LPCSTR)152);
    pfn_AddMRUStringW pAddW = (pfn_AddMRUStringW)GetProcAddress(cc6, (LPCSTR)401);
    pfn_FindMRUStringW pFindW = (pfn_FindMRUStringW)GetProcAddress(cc6, (LPCSTR)402);
    pfn_AddMRUData pAddD = (pfn_AddMRUData)GetProcAddress(cc6, (LPCSTR)167);
    pfn_FindMRUData pFindD = (pfn_FindMRUData)GetProcAddress(cc6, (LPCSTR)169);
    CHECK(pCreateW && pFree && pAddW && pFindW && pAddD && pFindD, "MRU ordinals resolved");
    if (pCreateW && pFree && pAddW && pFindW && pAddD && pFindD) {
        HKEY hk = NULL;
        WCHAR sub[64];
        swprintf(sub, 64, L"Software\\TitaniaTestH10W2B_%lu", (unsigned long)GetCurrentProcessId());
        RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);

        /* Bad cmp_fn (string MRU) */
        MRUINFOW_ mi = { sizeof(mi), 4, 0, hk, L"s_bad", g_noaccess };
        HANDLE hm = pCreateW(&mi);
        CHECK(hm != NULL, "CreateMRUListW(bad cmp)");
        if (hm) {
            CHECK(pAddW(hm, L"one") == 0, "AddMRUStringW first item");
            CHECK(pFindW(hm, L"one", NULL) == -1, "FindMRUStringW(bad cmp) -> -1 without crash");
            CHECK(pAddW(hm, L"two") >= 0, "AddMRUStringW(bad cmp) second item without crash");
            pFree(hm);
        }

        /* Bad cmp_fn (binary MRU) */
        MRUINFOW_ mib = { sizeof(mib), 4, 1 /* MRUF_BINARY_LIST */, hk, L"b_bad", g_noaccess };
        HANDLE hmb = pCreateW(&mib);
        CHECK(hmb != NULL, "CreateMRUListW(binary bad cmp)");
        if (hmb) {
            static const BYTE d1[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
            static const BYTE d2[8] = { 9, 8, 7, 6, 5, 4, 3, 2 };
            CHECK(pAddD(hmb, d1, sizeof(d1)) == 0, "AddMRUData first item");
            CHECK(pFindD(hmb, d1, sizeof(d1), NULL) == -1, "FindMRUData(bad cmp) -> -1 without crash");
            CHECK(pAddD(hmb, d2, sizeof(d2)) >= 0, "AddMRUData(bad cmp) second item without crash");
            pFree(hmb);
        }

        /* Throwing cmp_fn (string + binary SEH AppCall + in_buf UnwindUndo) */
        MRUINFOW_ mis = { sizeof(mis), 4, 0, hk, L"s_seh", (void *)mru_throw_cmpw };
        HANDLE hms = pCreateW(&mis);
        if (hms) {
            CHECK(pAddW(hms, L"one") == 0, "AddMRUStringW(seh) first");
            struct mru_seh_ctx ctx = { hms, pFindW, pAddD, pFindD, 0 };
            struct seh_node sn = { 0, 0 };
            CHECK(seh_call(mru_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
                  "FindMRUStringW SEH caught via AppCall");
            pFree(hms);
        }
        MRUINFOW_ mibs = { sizeof(mibs), 4, 1, hk, L"b_seh", (void *)mru_throw_cmpb };
        HANDLE hmbs = pCreateW(&mibs);
        if (hmbs) {
            static const BYTE d1[64] = { 7 };
            CHECK(pAddD(hmbs, d1, sizeof(d1)) == 0, "AddMRUData(seh) first");
            struct mru_seh_ctx ctx = { hmbs, pFindW, pAddD, pFindD, 1 };
            struct seh_node sn = { 0, 0 };
            CHECK(seh_call(mru_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
                  "AddMRUData SEH caught via AppCall");
            ctx.op = 2; sn.asked = 0; sn.code = 0;
            CHECK(seh_call(mru_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
                  "FindMRUData SEH caught via AppCall");
            pFree(hmbs);
        }
        if (hk) RegCloseKey(hk);
        RegDeleteTreeW(HKEY_CURRENT_USER, sub);
    }

    /* 6. TaskDialogIndirect unprobed callback + valid callback */
    typedef HRESULT (WINAPI *pfn_TDI)(const TASKDIALOGCONFIG *, int *, int *, BOOL *);
    pfn_TDI pTdi = (pfn_TDI)GetProcAddress(cc6, (LPCSTR)345);
    CHECK(pTdi != NULL, "TaskDialogIndirect (#345) resolved");
    if (pTdi) {
        TASKDIALOGCONFIG cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.cbSize = sizeof(cfg);
        cfg.dwCommonButtons = TDCBF_OK_BUTTON;
        cfg.pszWindowTitle = L"H10U7";
        cfg.pszContent = L"probe";
        cfg.pfCallback = (PFTASKDIALOGCALLBACK)g_noaccess;

        g_cbt_closed = 0;
        g_cbt_hook = SetWindowsHookExW(WH_CBT, td_cbt_proc, NULL, GetCurrentThreadId());
        int btn = 0;
        HRESULT hr = pTdi(&cfg, &btn, NULL, NULL);
        if (g_cbt_hook) { UnhookWindowsHookEx(g_cbt_hook); g_cbt_hook = NULL; }
        CHECK(hr == S_OK && btn == IDOK, "TaskDialogIndirect(bad callback) hr=0x%08lx btn=%d",
              (unsigned long)hr, btn);

        g_td_created = 0;
        cfg.pfCallback = td_ok_cb;
        btn = 0;
        hr = pTdi(&cfg, &btn, NULL, NULL);
        CHECK(hr == S_OK && btn == IDOK && g_td_created == 1,
              "TaskDialogIndirect(valid callback) hr=0x%08lx btn=%d created=%d",
              (unsigned long)hr, btn, g_td_created);
    }
}

/* ==================================================================
 * H10U-12: TreeView & ListView sort comparator probes + AppCall
 * ================================================================== */
static int CALLBACK tv_throw_cmp(LPARAM a, LPARAM b, LPARAM d)
{
    (void)a; (void)b; (void)d;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}
static int CALLBACK tv_ok_cmp(LPARAM a, LPARAM b, LPARAM d)
{
    (void)d;
    return a < b ? -1 : (a > b ? 1 : 0);
}
static int CALLBACK lv_grp_throw_cmp(INT a, INT b, void *d)
{
    (void)a; (void)b; (void)d;
    RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 0;
}
static int CALLBACK lv_grp_ok_cmp(INT a, INT b, void *d)
{
    (void)d;
    return a < b ? -1 : (a > b ? 1 : 0);
}

struct sort_seh_ctx {
    HWND hw;
    int kind; /* 0=TV, 1=LV_ITEMS, 2=LV_INSGRP, 3=LV_SORTGRP */
};
static void sort_seh_fn(void *arg)
{
    struct sort_seh_ctx *c = (struct sort_seh_ctx *)arg;
    if (c->kind == 0) {
        TVSORTCB scb = { TVI_ROOT, tv_throw_cmp, 0 };
        SendMessageW(c->hw, TVM_SORTCHILDRENCB, 0, (LPARAM)&scb);
    } else if (c->kind == 1) {
        SendMessageW(c->hw, LVM_SORTITEMS, 0, (LPARAM)tv_throw_cmp);
    } else if (c->kind == 2) {
        LVINSERTGROUPSORTED igs;
        memset(&igs, 0, sizeof(igs));
        igs.pfnGroupCompare = lv_grp_throw_cmp;
        igs.lvGroup.cbSize = sizeof(igs.lvGroup);
        igs.lvGroup.mask = LVGF_GROUPID | LVGF_HEADER;
        igs.lvGroup.iGroupId = 15;
        igs.lvGroup.pszHeader = (LPWSTR)L"g15";
        SendMessageW(c->hw, LVM_INSERTGROUPSORTED, (WPARAM)&igs, 0);
    } else {
        SendMessageW(c->hw, LVM_SORTGROUPS, (WPARAM)lv_grp_throw_cmp, 0);
    }
}

static void test_h10u12_tv_lv_sort(void)
{
    /* TreeView */
    HWND tv = CreateWindowExW(0, L"SysTreeView32", L"", WS_CHILD, 0, 0, 200, 200,
                              GetDesktopWindow(), NULL, NULL, NULL);
    CHECK(tv != NULL, "CreateWindow SysTreeView32");
    if (tv) {
        LPARAM vals[3] = { 30, 10, 20 };
        for (int i = 0; i < 3; i++) {
            TVINSERTSTRUCTW ins;
            memset(&ins, 0, sizeof(ins));
            ins.hParent = TVI_ROOT;
            ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT | TVIF_PARAM;
            ins.item.pszText = (LPWSTR)L"node";
            ins.item.lParam = vals[i];
            SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        }
        CHECK(SendMessageW(tv, TVM_SORTCHILDRENCB, 0, (LPARAM)g_noaccess) == FALSE,
              "TVM_SORTCHILDRENCB(bad struct ptr) -> FALSE");
        TVSORTCB bad_scb = { TVI_ROOT, (PFNTVCOMPARE)g_noaccess, 0 };
        CHECK(SendMessageW(tv, TVM_SORTCHILDRENCB, 0, (LPARAM)&bad_scb) == FALSE,
              "TVM_SORTCHILDRENCB(bad cmp ptr) -> FALSE");

        struct sort_seh_ctx ctx = { tv, 0 };
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(sort_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "TVM_SORTCHILDRENCB SEH caught via AppCall");

        TVSORTCB ok_scb = { TVI_ROOT, tv_ok_cmp, 0 };
        CHECK(SendMessageW(tv, TVM_SORTCHILDRENCB, 0, (LPARAM)&ok_scb) == TRUE,
              "TVM_SORTCHILDRENCB normal sort works after SEH");
        HTREEITEM first = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
        TVITEMW it = { TVIF_PARAM, first };
        CHECK(SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&it) && it.lParam == 10,
              "TreeView sorted first lParam==10 (got %ld)", (long)it.lParam);
        DestroyWindow(tv);
    }

    /* ListView (runs under v6 ActCtx so group messages are active) */
    HWND lv = CreateWindowExW(0, L"SysListView32", L"", WS_CHILD | LVS_REPORT, 0, 0, 200, 200,
                              GetDesktopWindow(), NULL, NULL, NULL);
    CHECK(lv != NULL, "CreateWindow SysListView32");
    if (lv) {
        LPARAM vals[3] = { 30, 10, 20 };
        for (int i = 0; i < 3; i++) {
            LVITEMW it;
            memset(&it, 0, sizeof(it));
            it.mask = LVIF_TEXT | LVIF_PARAM;
            it.iItem = i;
            it.pszText = (LPWSTR)L"item";
            it.lParam = vals[i];
            SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        }
        CHECK(SendMessageW(lv, LVM_SORTITEMS, 0, (LPARAM)g_noaccess) == FALSE,
              "LVM_SORTITEMS(bad cmp) -> FALSE");
        CHECK(SendMessageW(lv, LVM_SORTITEMSEX, 0, (LPARAM)g_noaccess) == FALSE,
              "LVM_SORTITEMSEX(bad cmp) -> FALSE");

        struct sort_seh_ctx ctx = { lv, 1 };
        struct seh_node sn = { 0, 0 };
        CHECK(seh_call(sort_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "LVM_SORTITEMS SEH caught via AppCall");

        /* Groups */
        int gids[2] = { 20, 10 };
        for (int i = 0; i < 2; i++) {
            LVGROUP g;
            memset(&g, 0, sizeof(g));
            g.cbSize = sizeof(g);
            g.mask = LVGF_GROUPID | LVGF_HEADER;
            g.iGroupId = gids[i];
            g.pszHeader = (LPWSTR)L"grp";
            CHECK(SendMessageW(lv, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&g) >= 0, "LVM_INSERTGROUP %d", gids[i]);
        }
        LVINSERTGROUPSORTED bad_igs;
        memset(&bad_igs, 0, sizeof(bad_igs));
        bad_igs.pfnGroupCompare = (PFNLVGROUPCOMPARE)g_noaccess;
        bad_igs.lvGroup.cbSize = sizeof(bad_igs.lvGroup);
        bad_igs.lvGroup.mask = LVGF_GROUPID | LVGF_HEADER;
        bad_igs.lvGroup.iGroupId = 15;
        bad_igs.lvGroup.pszHeader = (LPWSTR)L"g15";
        CHECK(SendMessageW(lv, LVM_INSERTGROUPSORTED, (WPARAM)&bad_igs, 0) == -1,
              "LVM_INSERTGROUPSORTED(bad cmp) -> -1");
        CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)g_noaccess, 0) == FALSE,
              "LVM_SORTGROUPS(bad cmp) -> FALSE");

        ctx.kind = 2; sn.asked = 0; sn.code = 0;
        CHECK(seh_call(sort_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "LVM_INSERTGROUPSORTED SEH caught via AppCall");
        ctx.kind = 3; sn.asked = 0; sn.code = 0;
        CHECK(seh_call(sort_seh_fn, &ctx, &sn) == 1 && sn.code == TEST_SEH_CODE,
              "LVM_SORTGROUPS SEH caught via AppCall");

        CHECK(SendMessageW(lv, LVM_SORTGROUPS, (WPARAM)lv_grp_ok_cmp, 0) == TRUE,
              "LVM_SORTGROUPS normal sort works after SEH");
        DestroyWindow(lv);
    }
}

/* ==================================================================
 * H10U-15: DTM_SETFORMATA CP_ACP conversion & page-wise probes
 * ================================================================== */
static void test_h10u15_dtm_setformat(void)
{
    HWND dt = CreateWindowExW(0, L"SysDateTimePick32", L"", WS_CHILD, 0, 0, 200, 30,
                              GetDesktopWindow(), NULL, NULL, NULL);
    CHECK(dt != NULL, "CreateWindow SysDateTimePick32");
    if (!dt) return;

    SYSTEMTIME st = { 2026, 5, 5, 15, 12, 30, 0, 0 };
    CHECK(SendMessageW(dt, DTM_SETSYSTEMTIME, GDT_VALID, (LPARAM)&st) == TRUE, "DTM_SETSYSTEMTIME");

    /* CP1252 0x80..0x9F bytes must decode via CP_ACP (Euro U+20AC, smart quotes U+201C/U+201D, TM U+2122) */
    if (GetACP() == 1252) {
        static const char fmt_a[] = "'\x80\x93\x94\x99' yyyy";
        CHECK(SendMessageA(dt, DTM_SETFORMATA, 0, (LPARAM)fmt_a) == TRUE, "DTM_SETFORMATA CP1252");
        WCHAR got[64] = { 0 };
        GetWindowTextW(dt, got, 64);
        static const WCHAR expect[] = { 0x20AC, 0x201C, 0x201D, 0x2122, ' ', '2', '0', '2', '6', 0 };
        CHECK(wcscmp(got, expect) == 0, "DTM_SETFORMATA CP1252 got[0..3]=%04x %04x %04x %04x",
              got[0], got[1], got[2], got[3]);

        /* Invalid pointers must return FALSE and preserve previous format */
        CHECK(SendMessageA(dt, DTM_SETFORMATA, 0, (LPARAM)g_noaccess) == FALSE,
              "DTM_SETFORMATA(noaccess) -> FALSE");
        CHECK(SendMessageW(dt, DTM_SETFORMATW, 0, (LPARAM)g_noaccess) == FALSE,
              "DTM_SETFORMATW(noaccess) -> FALSE");
        memset(got, 0, sizeof(got));
        GetWindowTextW(dt, got, 64);
        CHECK(wcscmp(got, expect) == 0, "bad DTM_SETFORMAT preserved previous format");
    }

    /* Page-boundary probing (terminated vs unterminated hitting guard page) */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
        /* Terminated A string right at page end */
        memcpy(pages + 4096 - 5, "yyyy", 5);
        CHECK(SendMessageA(dt, DTM_SETFORMATA, 0, (LPARAM)(pages + 4096 - 5)) == TRUE,
              "DTM_SETFORMATA page-edge NUL ok");
        WCHAR got[64] = { 0 };
        GetWindowTextW(dt, got, 64);
        CHECK(wcscmp(got, L"2026") == 0, "DTM_SETFORMATA page-edge text");
        /* Unterminated A string hitting guard page */
        memcpy(pages + 4096 - 4, "yyyy", 4);
        CHECK(SendMessageA(dt, DTM_SETFORMATA, 0, (LPARAM)(pages + 4096 - 4)) == FALSE,
              "DTM_SETFORMATA unterminated at guard -> FALSE");

        /* Terminated W string right at page end */
        const WCHAR wfmt[] = L"MM-dd";
        memcpy(pages + 4096 - sizeof(wfmt), wfmt, sizeof(wfmt));
        CHECK(SendMessageW(dt, DTM_SETFORMATW, 0, (LPARAM)(pages + 4096 - sizeof(wfmt))) == TRUE,
              "DTM_SETFORMATW page-edge NUL ok");
        memset(got, 0, sizeof(got));
        GetWindowTextW(dt, got, 64);
        CHECK(wcscmp(got, L"05-15") == 0, "DTM_SETFORMATW page-edge text");
        /* Unterminated W string hitting guard page */
        const WCHAR wunterm[2] = { 'M', 'M' };
        memcpy(pages + 4096 - sizeof(wunterm), wunterm, sizeof(wunterm));
        CHECK(SendMessageW(dt, DTM_SETFORMATW, 0, (LPARAM)(pages + 4096 - sizeof(wunterm))) == FALSE,
              "DTM_SETFORMATW unterminated at guard -> FALSE");
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    DestroyWindow(dt);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(g_noaccess && g_readonly, "VirtualAlloc guard pages");

    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TREEVIEW_CLASSES | ICC_DATE_CLASSES };
    InitCommonControlsEx(&icc);

    test_h10u3_richedit();
    test_h10u15_dtm_setformat();

    char mp[MAX_PATH + 32] = { 0 };
    ULONG_PTR cookie = 0;
    HANDLE hctx = push_cc6_actctx(mp, &cookie);
    HMODULE cc6 = LoadLibraryW(L"comctl32.dll");
    CHECK(cc6 != NULL, "LoadLibrary v6 comctl32.dll");
    if (cc6) {
        test_h10u7_and_h10u13(cc6);
        test_h10u12_tv_lv_sort();
        FreeLibrary(cc6);
    }
    if (hctx != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(hctx);
    }
    if (mp[0]) DeleteFileA(mp);

    VirtualFree(g_noaccess, 0, MEM_RELEASE);
    VirtualFree(g_readonly, 0, MEM_RELEASE);

    if (!g_fails) printf("TEST_H10_W2B_CONTROLS_1440 OK\n");
    return g_fails ? 1 : 0;
}
