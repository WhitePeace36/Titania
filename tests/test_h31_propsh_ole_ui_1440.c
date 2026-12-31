/*
 * Focused regression tests for Bug Hunt 31 UI/DComp/OLEDrag/PropSheet/Theme/Magnification fixes
 * (w1440-h31-propsh-ole-ui):
 *   1. H31-WGD-04: propsheet SEH unwind across PSPCB_ADDREF, PSPCB_CREATE, page WM_INITDIALOG,
 *                  and PSPCB_RELEASE (CreatePropertySheetPageW / PropertySheetW / DestroyPropertySheetPage).
 *   2. H31-WGD-04 + H31-CSW-07: oledrag IDragSourceHelper::InitializeFromBitmap & InitializeFromWindow
 *                  SEH unwind (verifying img.bmp is deleted on unwind, no leak across repeated unwinds)
 *                  and DropDataObject::GetDataHere short-write + zero-write handling.
 *   3. H31-GFX-04 + H31-WGD-08: NtDCompositionCreateBufferCollection, DCompositionCreateSurfaceHandle,
 *                  CreateDCompositionHwndTarget, and GetDCompositionHwndBitmap bad/RO out-pointer rollback.
 *   4. H31-WGD-08 + H31-WGD-09: uxtheme GetThemeBitmap & GetThemeBackgroundRegion bad/RO out rollback.
 *   5. H31-WGD-08: cursoricon GetIconInfo & GetIconInfoExW/A bad/RO out rollback (zero GDI leak).
 *   6. H31-WGD-07: richedit TOM ITextDocument / ITextDocument2Old bad/RO out-pointer validation.
 *   7. H31-WGD-09 + H31-WGD-06: ui_satellites MagSetWindowFilterList / MagGetWindowFilterList > 4096
 *                  entries + OOM/overflow rejection, and trayicon Shell_NotifyIconW dynamic path init.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <shellapi.h>
#include <objbase.h>
#include <ole2.h>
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

#define EXC_H31_TEST 0xE0003101u

/* ---- Dual-arch real SEH unwind helper (RtlUnwindEx / RtlUnwind) ---- */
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
 * 1. H31-WGD-04: PropSheet SEH unwind safety (PSPCB_ADDREF / CREATE / DlgProc / RELEASE)
 * ============================================================================ */
typedef struct {
    DLGTEMPLATE dt;
    WORD menu, cls, title;
} MinDlgTemplate;

static const MinDlgTemplate g_page_tmpl = {
    { DS_CONTROL | WS_CHILD, 0, 0, 0, 0, 80, 40 }, 0, 0, 0
};

static int g_psp_throw_msg = -1;
static int g_dlg_throw = 0;
static int g_dlg_throw_size = 0;
static int g_wm_size_hits = 0;
static jmp_buf g_size_jb;

static UINT CALLBACK ps_cb_throw(HWND h, UINT msg, LPPROPSHEETPAGEW psp)
{
    (void)h; (void)psp;
    if ((int)msg == g_psp_throw_msg) RaiseException(EXC_H31_TEST, 0, 0, NULL);
    return 1;
}

static INT_PTR CALLBACK ps_dlg_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        if (g_dlg_throw) RaiseException(EXC_H31_TEST, 0, 0, NULL);
        if (!g_dlg_throw_size)
            PostMessageW(GetParent(h), PSM_PRESSBUTTON, PSBTN_CANCEL, 0);
        return TRUE;
    }
    if (msg == WM_SIZE && g_dlg_throw_size == 2) {
        g_wm_size_hits++;
        longjmp(g_size_jb, 1);
    }
    return FALSE;
}

typedef HPROPSHEETPAGE (WINAPI *pCreatePSP_W)(LPCPROPSHEETPAGEW);
typedef BOOL (WINAPI *pDestroyPSP)(HPROPSHEETPAGE);
typedef INT_PTR (WINAPI *pPropSheetW)(LPCPROPSHEETHEADERW);

struct ps_ctx {
    pCreatePSP_W create_page;
    pDestroyPSP destroy_page;
    pPropSheetW prop_sheet;
    HPROPSHEETPAGE hpsp;
    PROPSHEETPAGEW psp;
    PROPSHEETHEADERW psh;
};

static void ps_do_create_page(void *arg)
{
    struct ps_ctx *c = (struct ps_ctx *)arg;
    c->hpsp = c->create_page(&c->psp);
}

static void ps_do_destroy_page(void *arg)
{
    struct ps_ctx *c = (struct ps_ctx *)arg;
    c->destroy_page(c->hpsp);
}

static void ps_do_sheet(void *arg)
{
    struct ps_ctx *c = (struct ps_ctx *)arg;
    c->prop_sheet(&c->psh);
}

static void test_propsheet_seh(void)
{
    HMODULE cctl = LoadLibraryW(L"comctl32.dll");
    CHECK(cctl != NULL, "LoadLibrary(comctl32)");
    if (!cctl) return;
    pCreatePSP_W pCreate = (pCreatePSP_W)(void *)GetProcAddress(cctl, "CreatePropertySheetPageW");
    pDestroyPSP pDestroy = (pDestroyPSP)(void *)GetProcAddress(cctl, "DestroyPropertySheetPage");
    pPropSheetW pSheet = (pPropSheetW)(void *)GetProcAddress(cctl, "PropertySheetW");
    CHECK(pCreate && pDestroy && pSheet, "comctl32 propsheet exports");
    if (!pCreate || !pDestroy || !pSheet) return;

    struct ps_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.create_page = pCreate;
    ctx.destroy_page = pDestroy;
    ctx.prop_sheet = pSheet;
    ctx.psp.dwSize = sizeof(PROPSHEETPAGEW);
    ctx.psp.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE | PSP_USECALLBACK;
    ctx.psp.pResource = &g_page_tmpl.dt;
    ctx.psp.pszTitle = L"ThrowPage";
    ctx.psp.pfnDlgProc = ps_dlg_proc;
    ctx.psp.pfnCallback = ps_cb_throw;

    /* 1a. Throw inside PSPCB_ADDREF (repeated) */
    g_psp_throw_msg = PSPCB_ADDREF;
    g_dlg_throw = 0;
    for (int i = 0; i < 16; i++) {
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(ps_do_create_page, &ctx, &sn);
        CHECK(caught == 1 && sn.code == EXC_H31_TEST, "propsheet PSPCB_ADDREF unwind #%d", i);
    }

    /* 1b. Throw inside PSPCB_RELEASE (repeated) */
    g_psp_throw_msg = -1;
    for (int i = 0; i < 16; i++) {
        ctx.hpsp = pCreate(&ctx.psp);
        CHECK(ctx.hpsp != NULL, "create page for release unwind #%d", i);
        if (!ctx.hpsp) break;
        g_psp_throw_msg = PSPCB_RELEASE;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(ps_do_destroy_page, &ctx, &sn);
        CHECK(caught == 1 && sn.code == EXC_H31_TEST, "propsheet PSPCB_RELEASE unwind #%d", i);
        g_psp_throw_msg = -1;
    }

    /* 1c. Throw inside PSPCB_CREATE during PropertySheetW (copy buffer + pg_ref + tmpl) */
    for (int i = 0; i < 8; i++) {
        g_psp_throw_msg = PSPCB_CREATE;
        g_dlg_throw = 0;
        memset(&ctx.psh, 0, sizeof(ctx.psh));
        ctx.psh.dwSize = sizeof(PROPSHEETHEADERW);
        ctx.psh.dwFlags = PSH_PROPSHEETPAGE;
        ctx.psh.pszCaption = L"UnwindSheet";
        ctx.psh.nPages = 1;
        ctx.psh.ppsp = &ctx.psp;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(ps_do_sheet, &ctx, &sn);
        CHECK(caught == 1 && sn.code == EXC_H31_TEST, "propsheet PSPCB_CREATE unwind #%d", i);
    }

    /* 1d. Throw inside page WM_INITDIALOG during PropertySheetW */
    for (int i = 0; i < 8; i++) {
        g_psp_throw_msg = -1;
        g_dlg_throw = 1;
        memset(&ctx.psh, 0, sizeof(ctx.psh));
        ctx.psh.dwSize = sizeof(PROPSHEETHEADERW);
        ctx.psh.dwFlags = PSH_PROPSHEETPAGE;
        ctx.psh.pszCaption = L"UnwindDlgSheet";
        ctx.psh.nPages = 1;
        ctx.psh.ppsp = &ctx.psp;
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(ps_do_sheet, &ctx, &sn);
        CHECK(caught == 1 && sn.code == EXC_H31_TEST, "propsheet WM_INITDIALOG unwind #%d", i);
    }

    /* 1e. Throw inside page WM_SIZE during layout(s) (PSM_RECALCPAGESIZES) */
    g_psp_throw_msg = -1;
    g_dlg_throw = 0;
    g_dlg_throw_size = 1;
    memset(&ctx.psh, 0, sizeof(ctx.psh));
    ctx.psh.dwSize = sizeof(PROPSHEETHEADERW);
    ctx.psh.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS;
    ctx.psh.pszCaption = L"LayoutUnwindSheet";
    ctx.psh.nPages = 1;
    ctx.psh.ppsp = &ctx.psp;
    HWND hsheet = (HWND)pSheet(&ctx.psh);
    CHECK(hsheet != NULL && IsWindow(hsheet), "modeless PropertySheetW for layout WM_SIZE unwind");
    if (hsheet && IsWindow(hsheet)) {
        HWND hpage = (HWND)SendMessageW(hsheet, WM_USER + 118 /* PSM_GETCURRENTPAGEHWND */, 0, 0);
        CHECK(hpage != NULL && IsWindow(hpage), "PSM_GETCURRENTPAGEHWND for layout WM_SIZE unwind");
        if (hpage && IsWindow(hpage)) {
            for (int i = 0; i < 8; i++) {
                g_dlg_throw_size = 1;
                MoveWindow(hpage, 0, 0, 10, 10, FALSE);
                g_wm_size_hits = 0;
                g_dlg_throw_size = 2;
                int caught = 0;
                if (!setjmp(g_size_jb)) {
                    SendMessageW(hsheet, WM_USER + 136 /* PSM_RECALCPAGESIZES */, 0, 0);
                } else {
                    caught = 1;
                }
                g_dlg_throw_size = 1;
                CHECK(caught == 1 && g_wm_size_hits == 1,
                      "propsheet layout WM_SIZE unwind #%d caught=%d hits=%d",
                      i, caught, g_wm_size_hits);
            }
        }
        g_dlg_throw_size = 0;
        DestroyWindow(hsheet);
    }
    g_dlg_throw_size = 0;

    /* 1f. Sanity: normal modal PropertySheetW still succeeds cleanly after unwinds */
    g_psp_throw_msg = -1;
    g_dlg_throw = 0;
    memset(&ctx.psh, 0, sizeof(ctx.psh));
    ctx.psh.dwSize = sizeof(PROPSHEETHEADERW);
    ctx.psh.dwFlags = PSH_PROPSHEETPAGE;
    ctx.psh.pszCaption = L"NormalSheet";
    ctx.psh.nPages = 1;
    ctx.psh.ppsp = &ctx.psp;
    INT_PTR r = pSheet(&ctx.psh);
    CHECK(r == 0, "propsheet post-unwind normal cancel expected 0, got %ld", (long)r);
}

/* ============================================================================
 * 2. H31-WGD-04 + H31-CSW-07: OLEDrag SEH unwind & GetDataHere short-write
 * ============================================================================ */
static const GUID T_CLSID_DragDropHelper = { 0x4657278A, 0x411B, 0x11D2, { 0x83,0x9A,0x00,0xC0,0x4F,0xD9,0x18,0xD0 } };
static const GUID T_IID_IDragSourceHelper = { 0xDE5BF786, 0x477A, 0x11D2, { 0x83,0x9D,0x00,0xC0,0x4F,0xD9,0x18,0xD0 } };

typedef struct { SIZE sizeDragImage; POINT ptOffset; HBITMAP hbmpDragImage; COLORREF crColorKey; } T_SHDRAGIMAGE;
typedef struct T_IDragSourceHelper T_IDragSourceHelper;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDragSourceHelper *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDragSourceHelper *);
    ULONG   (WINAPI *Release)(T_IDragSourceHelper *);
    HRESULT (WINAPI *InitializeFromBitmap)(T_IDragSourceHelper *, T_SHDRAGIMAGE *, IDataObject *);
    HRESULT (WINAPI *InitializeFromWindow)(T_IDragSourceHelper *, HWND, POINT *, IDataObject *);
} T_IDragSourceHelperVtbl;
struct T_IDragSourceHelper { const T_IDragSourceHelperVtbl *lpVtbl; };

typedef struct {
    IDataObject iface;
    LONG refs;
    int throw_on_addref;
    int throw_on_release;
} ThrowDataObj;

static HRESULT WINAPI td_qi(IDataObject *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDataObject)) {
        *out = p;
        p->lpVtbl->AddRef(p);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDataObject *p)
{
    ThrowDataObj *self = (ThrowDataObj *)p;
    if (self->throw_on_addref) RaiseException(EXC_H31_TEST, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI td_release(IDataObject *p)
{
    ThrowDataObj *self = (ThrowDataObj *)p;
    if (self->throw_on_release) RaiseException(EXC_H31_TEST, 0, 0, NULL);
    return (ULONG)InterlockedDecrement(&self->refs);
}
static HRESULT WINAPI td_unimpl1(IDataObject *p, FORMATETC *f, STGMEDIUM *m) { (void)p; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI td_unimpl2(IDataObject *p, FORMATETC *f) { (void)p; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI td_unimpl3(IDataObject *p, FORMATETC *f, FORMATETC *o) { (void)p; (void)f; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI td_unimpl4(IDataObject *p, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)p; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI td_unimpl5(IDataObject *p, DWORD d, IEnumFORMATETC **o) { (void)p; (void)d; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI td_unimpl6(IDataObject *p, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)p; (void)f; (void)fl; (void)s; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI td_unimpl7(IDataObject *p, DWORD c) { (void)p; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI td_unimpl8(IDataObject *p, IEnumSTATDATA **o) { (void)p; (void)o; return E_NOTIMPL; }

static IDataObjectVtbl g_td_vtbl = {
    td_qi, td_addref, td_release,
    td_unimpl1, td_unimpl1, td_unimpl2, td_unimpl3, td_unimpl4, td_unimpl5, td_unimpl6, td_unimpl7, td_unimpl8
};

static UINT g_msg_getdrag = 0;
static HBITMAP g_last_win_bmp = NULL;

static LRESULT CALLBACK drag_img_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (g_msg_getdrag && m == g_msg_getdrag && lp) {
        T_SHDRAGIMAGE *si = (T_SHDRAGIMAGE *)lp;
        si->sizeDragImage.cx = 32;
        si->sizeDragImage.cy = 32;
        si->ptOffset.x = 4;
        si->ptOffset.y = 4;
        si->crColorKey = 0;
        g_last_win_bmp = CreateBitmap(32, 32, 1, 32, NULL);
        si->hbmpDragImage = g_last_win_bmp;
        return 1;
    }
    return DefWindowProcW(h, m, wp, lp);
}

struct dsh_ctx {
    T_IDragSourceHelper *dsh;
    T_SHDRAGIMAGE img;
    HWND hwnd;
    IDataObject *data;
};

static void dsh_do_bmp(void *arg)
{
    struct dsh_ctx *c = (struct dsh_ctx *)arg;
    c->dsh->lpVtbl->InitializeFromBitmap(c->dsh, &c->img, c->data);
}

static void dsh_do_win(void *arg)
{
    struct dsh_ctx *c = (struct dsh_ctx *)arg;
    POINT pt = { 0, 0 };
    c->dsh->lpVtbl->InitializeFromWindow(c->dsh, c->hwnd, &pt, c->data);
}

/* Short-writing IStream for DropDataObject::GetDataHere */
typedef struct {
    IStream iface;
    LONG refs;
    int zero_write;
    ULONG max_step;
    size_t len;
    char buf[128];
} ShortStream;

static HRESULT WINAPI ss_qi(IStream *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IStream) || IsEqualIID(iid, &IID_ISequentialStream)) {
        *out = p; InterlockedIncrement(&((ShortStream *)p)->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ss_addref(IStream *p) { return (ULONG)InterlockedIncrement(&((ShortStream *)p)->refs); }
static ULONG WINAPI ss_release(IStream *p) { return (ULONG)InterlockedDecrement(&((ShortStream *)p)->refs); }
static HRESULT WINAPI ss_read(IStream *p, void *pv, ULONG cb, ULONG *pcb) { (void)p; (void)pv; (void)cb; if (pcb) *pcb = 0; return E_NOTIMPL; }
static HRESULT WINAPI ss_write(IStream *p, const void *pv, ULONG cb, ULONG *pcb)
{
    ShortStream *s = (ShortStream *)p;
    if (s->zero_write) { if (pcb) *pcb = 0; return S_OK; }
    ULONG take = cb < s->max_step ? cb : s->max_step;
    if (s->len + take > sizeof(s->buf)) take = (ULONG)(sizeof(s->buf) - s->len);
    if (take) memcpy(s->buf + s->len, pv, take);
    s->len += take;
    if (pcb) *pcb = take;
    return S_OK;
}
static HRESULT WINAPI ss_seek(IStream *p, LARGE_INTEGER d, DWORD o, ULARGE_INTEGER *n) { (void)p; (void)d; (void)o; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ss_setsize(IStream *p, ULARGE_INTEGER n) { (void)p; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI ss_copyto(IStream *p, IStream *q, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)p; (void)q; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ss_commit(IStream *p, DWORD f) { (void)p; (void)f; return S_OK; }
static HRESULT WINAPI ss_revert(IStream *p) { (void)p; return E_NOTIMPL; }
static HRESULT WINAPI ss_lock(IStream *p, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { (void)p; (void)o; (void)c; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI ss_stat(IStream *p, STATSTG *s, DWORD f) { (void)p; (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ss_clone(IStream *p, IStream **o) { (void)p; (void)o; return E_NOTIMPL; }

static IStreamVtbl g_ss_vtbl = {
    ss_qi, ss_addref, ss_release, ss_read, ss_write,
    ss_seek, ss_setsize, ss_copyto, ss_commit, ss_revert, ss_lock, ss_lock, ss_stat, ss_clone
};

static int g_gdh_checked = 0;
typedef struct {
    IDropTarget iface;
    LONG refs;
} ShortDropTarget;

static HRESULT WINAPI sdt_qi(IDropTarget *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IDropTarget)) { *out = p; InterlockedIncrement(&((ShortDropTarget *)p)->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI sdt_addref(IDropTarget *p) { return (ULONG)InterlockedIncrement(&((ShortDropTarget *)p)->refs); }
static ULONG WINAPI sdt_release(IDropTarget *p) { return (ULONG)InterlockedDecrement(&((ShortDropTarget *)p)->refs); }
static HRESULT WINAPI sdt_enter(IDropTarget *p, IDataObject *data, DWORD ks, POINTL pt, DWORD *eff)
{
    (void)p; (void)ks; (void)pt;
    if (eff) *eff = DROPEFFECT_COPY;
    if (data) {
        FORMATETC fe = { CF_TEXT, NULL, DVASPECT_CONTENT, -1, TYMED_ISTREAM };
        ShortStream ss;
        memset(&ss, 0, sizeof(ss));
        ss.iface.lpVtbl = &g_ss_vtbl;
        ss.refs = 1;
        ss.max_step = 3;
        STGMEDIUM sm;
        memset(&sm, 0, sizeof(sm));
        sm.tymed = TYMED_ISTREAM;
        sm.pstm = &ss.iface;
        HRESULT hr = data->lpVtbl->GetDataHere(data, &fe, &sm);
        CHECK(hr == S_OK && ss.len == 13 && memcmp(ss.buf, "hello-world!\0", 13) == 0,
              "GetDataHere short-write hr=%#lx len=%u", (unsigned long)hr, (unsigned)ss.len);

        memset(&ss, 0, sizeof(ss));
        ss.iface.lpVtbl = &g_ss_vtbl;
        ss.refs = 1;
        ss.zero_write = 1;
        sm.pstm = &ss.iface;
        hr = data->lpVtbl->GetDataHere(data, &fe, &sm);
        CHECK(hr == STG_E_MEDIUMFULL, "GetDataHere zero-write expected STG_E_MEDIUMFULL, got %#lx", (unsigned long)hr);
        g_gdh_checked = 1;
    }
    return S_OK;
}
static HRESULT WINAPI sdt_over(IDropTarget *p, DWORD ks, POINTL pt, DWORD *eff) { (void)p; (void)ks; (void)pt; if (eff) *eff = DROPEFFECT_COPY; return S_OK; }
static HRESULT WINAPI sdt_leave(IDropTarget *p) { (void)p; return S_OK; }
static HRESULT WINAPI sdt_drop(IDropTarget *p, IDataObject *d, DWORD ks, POINTL pt, DWORD *eff) { (void)p; (void)d; (void)ks; (void)pt; if (eff) *eff = DROPEFFECT_COPY; return S_OK; }

static IDropTargetVtbl g_sdt_vtbl = { sdt_qi, sdt_addref, sdt_release, sdt_enter, sdt_over, sdt_leave, sdt_drop };

static void test_oledrag_seh_and_shortwrite(void)
{
    CHECK(SUCCEEDED(OleInitialize(NULL)), "OleInitialize");
    T_IDragSourceHelper *dsh = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_DragDropHelper, NULL, CLSCTX_INPROC_SERVER, &T_IID_IDragSourceHelper, (void **)&dsh);
    CHECK(hr == S_OK && dsh != NULL, "CoCreateInstance(DragDropHelper) hr=%#lx", (unsigned long)hr);
    if (!dsh) { OleUninitialize(); return; }

    /* 2a. InitializeFromBitmap SEH unwind inside data->AddRef() */
    HBITMAP bmp = CreateBitmap(64, 64, 1, 32, NULL);
    CHECK(bmp != NULL, "CreateBitmap(64x64)");
    ThrowDataObj td;
    memset(&td, 0, sizeof(td));
    td.iface.lpVtbl = &g_td_vtbl;
    td.refs = 1;
    td.throw_on_addref = 1;

    struct dsh_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.dsh = dsh;
    ctx.img.sizeDragImage.cx = 64;
    ctx.img.sizeDragImage.cy = 64;
    ctx.img.hbmpDragImage = bmp;
    ctx.data = &td.iface;
    for (int i = 0; i < 16; i++) {
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(dsh_do_bmp, &ctx, &sn);
        CHECK(caught == 1 && sn.code == EXC_H31_TEST, "InitializeFromBitmap SEH unwind #%d", i);
    }
    /* Bitmap was NOT deleted because InitializeFromBitmap unwound before committing */
    CHECK(GetObjectType(bmp) == OBJ_BITMAP, "InitializeFromBitmap caller bmp still alive after AddRef unwind");
    DeleteObject(bmp);

    /* 2b. InitializeFromWindow SEH unwind inside data->AddRef(): returned img.bmp MUST be deleted! */
    g_msg_getdrag = RegisterWindowMessageW(L"ShellGetDragImage");
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = drag_img_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H31DragImgTestCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowW(wc.lpszClassName, L"", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindow for InitializeFromWindow");
    if (hw) {
        ctx.hwnd = hw;
        for (int i = 0; i < 8; i++) {
            g_last_win_bmp = NULL;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(dsh_do_win, &ctx, &sn);
            CHECK(caught == 1 && sn.code == EXC_H31_TEST, "InitializeFromWindow SEH unwind #%d", i);
            CHECK(g_last_win_bmp != NULL && GetObjectType(g_last_win_bmp) == 0,
                  "InitializeFromWindow leaked img.bmp on SEH unwind #%d", i);
        }
        /* 2c. DropDataObject::GetDataHere short-write & zero-write via TitaniaInjectDrag */
        typedef LONG (WINAPI *inject_t)(int, HWND, int, int, const char *, DWORD, char *);
        inject_t pInject = (inject_t)(void *)GetProcAddress(GetModuleHandleW(L"ole32.dll"), "TitaniaInjectDrag");
        int inject_ok = pInject && pInject(4, hw, 0, 0, NULL, 0, NULL) != -2;
        CHECK(inject_ok, "TitaniaInjectDrag available (TITANIA_TEST_HOOKS=1 required)");
        if (inject_ok) {
            ShortDropTarget sdt;
            sdt.iface.lpVtbl = &g_sdt_vtbl;
            sdt.refs = 1;
            HRESULT reg_hr = RegisterDragDrop(hw, &sdt.iface);
            CHECK(reg_hr == S_OK, "RegisterDragDrop hr=%#lx", (unsigned long)reg_hr);
            if (reg_hr == S_OK) {
                ShowWindow(hw, SW_SHOW);
                static const char items[] = "text/plain;charset=utf-8\0hello-world!\0\0";
                CHECK(pInject(0, hw, 10, 10, items, DROPEFFECT_COPY, NULL) == 1, "TitaniaInjectDrag enter");
                MSG m;
                while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
                pInject(2, hw, 10, 10, NULL, 0, NULL);
                while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
                RevokeDragDrop(hw);
                CHECK(g_gdh_checked == 1, "DropDataObject::GetDataHere short-write path exercised");
            }
        }
        DestroyWindow(hw);
    }

    dsh->lpVtbl->Release(dsh);
    OleUninitialize();
}

/* ============================================================================
 * 3. H31-WGD-08 & H31-GFX-04: DComp / win32u / user32_dwm_band_ext rollback
 * ============================================================================ */
typedef struct T_IDXGIFactoryMedia T_IDXGIFactoryMedia;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDXGIFactoryMedia *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDXGIFactoryMedia *);
    ULONG   (WINAPI *Release)(T_IDXGIFactoryMedia *);
    HRESULT (WINAPI *CreateSwapChainForCompositionSurfaceHandle)(T_IDXGIFactoryMedia *, IUnknown *, HANDLE, const void *, void *, void **);
    HRESULT (WINAPI *CreateDecodeSwapChainForCompositionSurfaceHandle)(T_IDXGIFactoryMedia *, IUnknown *, HANDLE, const void *, void *, void *, void **);
} T_IDXGIFactoryMediaVtbl;
struct T_IDXGIFactoryMedia { const T_IDXGIFactoryMediaVtbl *lpVtbl; };

typedef int64_t (WINAPI *pfn_DcompTest)(int);
static pfn_DcompTest g_dc_test_fn = NULL;
static int64_t g_fm_qi_state = 0;

typedef struct { IUnknown iface; } FmThrowDev;
static HRESULT WINAPI fm_dev_qi(IUnknown *p, REFIID iid, void **out)
{
    (void)p; (void)iid;
    if (out) *out = NULL;
    if (g_dc_test_fn) g_fm_qi_state = g_dc_test_fn(13);
    RaiseException(EXC_H31_TEST, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG WINAPI fm_dev_addref(IUnknown *p) { (void)p; return 1; }
static ULONG WINAPI fm_dev_release(IUnknown *p) { (void)p; return 1; }
static IUnknownVtbl g_fm_dev_vtbl = { fm_dev_qi, fm_dev_addref, fm_dev_release };

struct fm_ctx {
    T_IDXGIFactoryMedia *fm;
    IUnknown *dev;
    HANDLE hsurf;
    uint32_t desc[12];
    void *sc;
};
static void fm_do_create(void *arg)
{
    struct fm_ctx *c = (struct fm_ctx *)arg;
    c->fm->lpVtbl->CreateSwapChainForCompositionSurfaceHandle(c->fm, c->dev, c->hsurf, c->desc, NULL, &c->sc);
}

static void test_dcomp_rollback(void *ro_page)
{
    /* 3a. win32u!NtDCompositionCreateBufferCollection RO pointer rollback */
    HMODULE w32u = LoadLibraryW(L"win32u.dll");
    if (w32u) {
#ifdef __x86_64__
        typedef LONG (WINAPI *pNtDcCBC)(HANDLE *);
#else
        typedef LONG (WINAPI *pNtDcCBC)(HANDLE *, ULONG, ULONG, ULONG, ULONG);
#endif
        pNtDcCBC pCbc = (pNtDcCBC)(void *)GetProcAddress(w32u, "NtDCompositionCreateBufferCollection");
        CHECK(pCbc != NULL, "win32u!NtDCompositionCreateBufferCollection");
        if (pCbc) {
            DWORD h0 = 0, h1 = 0;
            GetProcessHandleCount(GetCurrentProcess(), &h0);
            for (int i = 0; i < 16; i++) {
#ifdef __x86_64__
                LONG st = pCbc((HANDLE *)ro_page);
#else
                LONG st = pCbc((HANDLE *)ro_page, 0, 0, 0, 0);
#endif
                CHECK(st == (LONG)0xC0000005L, "NtDCompositionCreateBufferCollection RO st=%#lx", (unsigned long)st);
            }
            GetProcessHandleCount(GetCurrentProcess(), &h1);
            CHECK(h1 == h0, "NtDCompositionCreateBufferCollection RO leaked handles (%lu -> %lu)", (unsigned long)h0, (unsigned long)h1);

            HANDLE hok = NULL;
#ifdef __x86_64__
            LONG st = pCbc(&hok);
#else
            LONG st = pCbc(&hok, 0, 0, 0, 0);
#endif
            CHECK(st == 0 && hok != NULL, "NtDCompositionCreateBufferCollection valid st=%#lx h=%p", (unsigned long)st, hok);
            if (hok) CloseHandle(hok);
        }
    }

    /* 3b. dcomp!DCompositionCreateSurfaceHandle RO pointer rollback */
    HMODULE dcomp = LoadLibraryW(L"dcomp.dll");
    if (dcomp) {
        typedef HRESULT (WINAPI *pDcCSH)(DWORD, void *, HANDLE *);
        pDcCSH pCsh = (pDcCSH)(void *)GetProcAddress(dcomp, "DCompositionCreateSurfaceHandle");
        CHECK(pCsh != NULL, "dcomp!DCompositionCreateSurfaceHandle");
        if (pCsh) {
            DWORD h0 = 0, h1 = 0;
            GetProcessHandleCount(GetCurrentProcess(), &h0);
            for (int i = 0; i < 16; i++) {
                HRESULT hr = pCsh(0x3u, NULL, (HANDLE *)ro_page);
                CHECK(FAILED(hr), "DCompositionCreateSurfaceHandle RO hr=%#lx", (unsigned long)hr);
            }
            GetProcessHandleCount(GetCurrentProcess(), &h1);
            CHECK(h1 == h0, "DCompositionCreateSurfaceHandle RO leaked handles (%lu -> %lu)", (unsigned long)h0, (unsigned long)h1);

            HANDLE hs = NULL;
            HRESULT hr = pCsh(0x3u, NULL, &hs);
            CHECK(hr == S_OK && hs != NULL, "DCompositionCreateSurfaceHandle valid hr=%#lx", (unsigned long)hr);
            if (hs) {
                /* 3d. FactoryMedia::CreateSwapChainForCompositionSurfaceHandle SEH unwind & obj_u at_end=false */
                pfn_DcompTest pDcTest = (pfn_DcompTest)(void *)GetProcAddress(dcomp, "TitaniaDcompTest");
                CHECK(pDcTest != NULL, "dcomp!TitaniaDcompTest");
                T_IDXGIFactoryMedia *fm = pDcTest ? (T_IDXGIFactoryMedia *)(uintptr_t)pDcTest(14) : NULL;
                CHECK(fm != NULL && (intptr_t)fm != -3, "TitaniaDcompTest(14) FactoryMedia (TITANIA_TEST_HOOKS=1 required)");
                if (fm && (intptr_t)fm != -3) {
                    g_dc_test_fn = pDcTest;
                    FmThrowDev dev = { { &g_fm_dev_vtbl } };
                    struct fm_ctx fctx;
                    memset(&fctx, 0, sizeof(fctx));
                    fctx.fm = fm;
                    fctx.dev = &dev.iface;
                    fctx.hsurf = hs;
                    /* RO out pointer rejected before touching hSurface */
                    HRESULT rhr = fm->lpVtbl->CreateSwapChainForCompositionSurfaceHandle(fm, &dev.iface, hs, fctx.desc, NULL, (void **)ro_page);
                    CHECK(rhr == (HRESULT)0x887A0001L, "FactoryMedia RO out hr=%#lx", (unsigned long)rhr);
                    for (int i = 0; i < 8; i++) {
                        g_fm_qi_state = 0;
                        struct seh_node sn = { 0, 0 };
                        int caught = seh_call(fm_do_create, &fctx, &sn);
                        int64_t after = pDcTest(13);
                        CHECK(caught == 1 && sn.code == EXC_H31_TEST, "FactoryMedia SEH unwind #%d", i);
                        CHECK((g_fm_qi_state & 1) == 1 && (g_fm_qi_state & 2) == 2 && (g_fm_qi_state >> 2) == 2,
                              "FactoryMedia obj_pin during QI #%d state=%lld (want found=1 at_end=1 refs=2)",
                              i, (long long)g_fm_qi_state);
                        CHECK((after & 1) == 0 && (after >> 2) == 1,
                              "FactoryMedia raw_obj after SEH unwind #%d state=%lld (want found=0 refs=1)",
                              i, (long long)after);
                    }
                    g_dc_test_fn = NULL;
                    fm->lpVtbl->Release(fm);
                }
                CloseHandle(hs);
                DWORD h2 = 0;
                GetProcessHandleCount(GetCurrentProcess(), &h2);
                CHECK(h2 == h0, "FactoryMedia SEH unwind leaked handles (%lu -> %lu)", (unsigned long)h0, (unsigned long)h2);
            }
        }
    }

    /* 3c. user32!CreateDCompositionHwndTarget & GetDCompositionHwndBitmap RO rollback */
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    typedef BOOL (WINAPI *pCrTgt)(HWND, BOOL, HANDLE *);
    typedef BOOL (WINAPI *pDsTgt)(HWND, BOOL);
    typedef BOOL (WINAPI *pGtBmp)(HWND, HANDLE *);
    pCrTgt pCreateTgt = (pCrTgt)(void *)GetProcAddress(u32, "CreateDCompositionHwndTarget");
    pDsTgt pDestroyTgt = (pDsTgt)(void *)GetProcAddress(u32, "DestroyDCompositionHwndTarget");
    pGtBmp pGetBmp = (pGtBmp)(void *)GetProcAddress(u32, "GetDCompositionHwndBitmap");
    CHECK(pCreateTgt && pDestroyTgt && pGetBmp, "user32 DComp hwnd target/bitmap exports");
    if (pCreateTgt && pDestroyTgt && pGetBmp) {
        HWND hw = CreateWindowW(L"STATIC", L"dc", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(hw != NULL, "CreateWindow for DComp target");
        if (hw) {
            SetLastError(0);
            BOOL ok = pCreateTgt(hw, FALSE, (HANDLE *)ro_page);
            CHECK(!ok && GetLastError() == ERROR_NOACCESS, "CreateDCompositionHwndTarget RO ok=%d err=%lu", ok, GetLastError());
            /* Must NOT be wedged in ERROR_ALREADY_EXISTS after RO failure! */
            HANDLE tgt = NULL;
            ok = pCreateTgt(hw, FALSE, &tgt);
            CHECK(ok && tgt != NULL, "CreateDCompositionHwndTarget valid after RO rollback ok=%d err=%lu", ok, GetLastError());
            if (ok) CHECK(pDestroyTgt(hw, FALSE), "DestroyDCompositionHwndTarget");

            DWORD g0 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
            for (int i = 0; i < 16; i++) {
                ok = pGetBmp(hw, (HANDLE *)ro_page);
                CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetDCompositionHwndBitmap RO #%d", i);
            }
            DWORD g1 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
            CHECK(g1 == g0, "GetDCompositionHwndBitmap RO leaked GDI (%lu -> %lu)", (unsigned long)g0, (unsigned long)g1);

            HANDLE hbm = NULL;
            ok = pGetBmp(hw, &hbm);
            CHECK(ok && hbm != NULL, "GetDCompositionHwndBitmap valid");
            if (hbm) DeleteObject(hbm);
            DestroyWindow(hw);
        }
    }
}

/* ============================================================================
 * 4. H31-WGD-08 + H31-WGD-09: uxtheme_ext GetThemeBitmap / Region rollback
 * ============================================================================ */
static void test_uxtheme_rollback(void *ro_page)
{
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    CHECK(ux != NULL, "LoadLibrary(uxtheme)");
    if (!ux) return;
    typedef HANDLE (WINAPI *pOpen)(HWND, LPCWSTR);
    typedef HRESULT (WINAPI *pClose)(HANDLE);
    typedef HRESULT (WINAPI *pGtb)(HANDLE, int, int, int, ULONG, HBITMAP *);
    typedef HRESULT (WINAPI *pGtbr)(HANDLE, HDC, int, int, const RECT *, HRGN *);
    pOpen pOpenTheme = (pOpen)(void *)GetProcAddress(ux, "OpenThemeData");
    pClose pCloseTheme = (pClose)(void *)GetProcAddress(ux, "CloseThemeData");
    pGtb pGetBmp = (pGtb)(void *)GetProcAddress(ux, "GetThemeBitmap");
    pGtbr pGetRgn = (pGtbr)(void *)GetProcAddress(ux, "GetThemeBackgroundRegion");
    CHECK(pOpenTheme && pCloseTheme && pGetBmp && pGetRgn, "uxtheme exports");
    if (!pOpenTheme || !pCloseTheme || !pGetBmp || !pGetRgn) return;

    HWND hw = CreateWindowW(L"BUTTON", L"b", WS_OVERLAPPEDWINDOW, 0, 0, 80, 30, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HANDLE ht = pOpenTheme(hw, L"Button");
    CHECK(ht != NULL, "OpenThemeData(Button)");
    if (ht) {
        DWORD g0 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        for (int i = 0; i < 16; i++) {
            HRESULT hr = pGetBmp(ht, 1, 1, 0, 0, (HBITMAP *)ro_page);
            CHECK(hr == E_POINTER, "GetThemeBitmap RO hr=%#lx", (unsigned long)hr);
        }
        RECT rc = { 0, 0, 20, 20 };
        for (int i = 0; i < 16; i++) {
            HRESULT hr = pGetRgn(ht, NULL, 1, 1, &rc, (HRGN *)ro_page);
            CHECK(hr == E_POINTER, "GetThemeBackgroundRegion RO hr=%#lx", (unsigned long)hr);
        }
        DWORD g1 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        CHECK(g1 == g0, "uxtheme RO leaked GDI (%lu -> %lu)", (unsigned long)g0, (unsigned long)g1);

        HBITMAP hb = NULL;
        CHECK(pGetBmp(ht, 1, 1, 0, 0, &hb) == S_OK && hb != NULL, "GetThemeBitmap valid");
        if (hb) DeleteObject(hb);
        HRGN hrgn = NULL;
        CHECK(pGetRgn(ht, NULL, 1, 1, &rc, &hrgn) == S_OK && hrgn != NULL, "GetThemeBackgroundRegion valid");
        if (hrgn) DeleteObject(hrgn);
        pCloseTheme(ht);
    }
    if (hw) DestroyWindow(hw);
}

/* ============================================================================
 * 5. H31-WGD-08: cursoricon GetIconInfo & GetIconInfoExW/A rollback
 * ============================================================================ */
static void test_cursoricon_rollback(void *ro_page)
{
    static DWORD xor_bits[16 * 16];
    static BYTE and_bits[16 * 16 / 8];
    for (int i = 0; i < 16 * 16; i++) xor_bits[i] = 0xFF112233u;
    HICON hi = CreateIcon(GetModuleHandleW(NULL), 16, 16, 1, 32, and_bits, (const BYTE *)xor_bits);
    CHECK(hi != NULL, "CreateIcon(16x16)");
    if (!hi) return;

    /* Prepare two RO pages with cbSize pre-filled for ICONINFOEXW and ICONINFOEXA */
    void *ro_exw = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ro_exa = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_exw && ro_exa, "VirtualAlloc RO ICONINFOEX pages");
    if (ro_exw && ro_exa) {
        DWORD oldp = 0;
        ((ICONINFOEXW *)ro_exw)->cbSize = sizeof(ICONINFOEXW);
        ((ICONINFOEXA *)ro_exa)->cbSize = sizeof(ICONINFOEXA);
        VirtualProtect(ro_exw, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(ro_exa, 4096, PAGE_READONLY, &oldp);

        DWORD g0 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        for (int i = 0; i < 32; i++) {
            CHECK(!GetIconInfo(hi, (PICONINFO)ro_page) && GetLastError() == ERROR_NOACCESS, "GetIconInfo RO #%d", i);
            CHECK(!GetIconInfoExW(hi, (ICONINFOEXW *)ro_exw) && GetLastError() == ERROR_NOACCESS, "GetIconInfoExW RO #%d", i);
            CHECK(!GetIconInfoExA(hi, (ICONINFOEXA *)ro_exa) && GetLastError() == ERROR_NOACCESS, "GetIconInfoExA RO #%d", i);
        }
        DWORD g1 = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
        CHECK(g1 == g0, "GetIconInfo/Ex RO leaked GDI (%lu -> %lu)", (unsigned long)g0, (unsigned long)g1);

        ICONINFO ii;
        memset(&ii, 0, sizeof(ii));
        CHECK(GetIconInfo(hi, &ii) && ii.hbmMask && ii.hbmColor, "GetIconInfo valid");
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);

        ICONINFOEXW exw;
        memset(&exw, 0, sizeof(exw));
        exw.cbSize = sizeof(exw);
        CHECK(GetIconInfoExW(hi, &exw) && exw.hbmMask && exw.hbmColor, "GetIconInfoExW valid");
        if (exw.hbmMask) DeleteObject(exw.hbmMask);
        if (exw.hbmColor) DeleteObject(exw.hbmColor);
    }
    if (ro_exw) VirtualFree(ro_exw, 0, MEM_RELEASE);
    if (ro_exa) VirtualFree(ro_exa, 0, MEM_RELEASE);
    DestroyIcon(hi);
}

/* ============================================================================
 * 6. H31-WGD-07: RichEdit TOM ITextDocument / ITextDocument2Old bad pointers
 * ============================================================================ */
static const GUID T_IID_ITextDocument2Old = { 0x01c25500, 0x4268, 0x11d1, { 0x88,0x3a,0x3c,0x8b,0x00,0xc1,0x00,0x00 } };

typedef struct T_ITextDocument2Old T_ITextDocument2Old;
typedef struct {
    /* IUnknown (0..2) */
    HRESULT (WINAPI *QueryInterface)(T_ITextDocument2Old *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ITextDocument2Old *);
    ULONG   (WINAPI *Release)(T_ITextDocument2Old *);
    /* IDispatch (3..6) */
    HRESULT (WINAPI *GetTypeInfoCount)(T_ITextDocument2Old *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ITextDocument2Old *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ITextDocument2Old *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ITextDocument2Old *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    /* ITextDocument (7..25) */
    HRESULT (WINAPI *GetName)(T_ITextDocument2Old *, BSTR *);
    HRESULT (WINAPI *GetSelection)(T_ITextDocument2Old *, void **);
    HRESULT (WINAPI *GetStoryCount)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *GetStoryRanges)(T_ITextDocument2Old *, void **);
    HRESULT (WINAPI *GetSaved)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *SetSaved)(T_ITextDocument2Old *, LONG);
    HRESULT (WINAPI *GetDefaultTabStop)(T_ITextDocument2Old *, float *);
    HRESULT (WINAPI *SetDefaultTabStop)(T_ITextDocument2Old *, float);
    HRESULT (WINAPI *New)(T_ITextDocument2Old *);
    HRESULT (WINAPI *Open)(T_ITextDocument2Old *, void *, LONG, LONG);
    HRESULT (WINAPI *Save)(T_ITextDocument2Old *, void *, LONG, LONG);
    HRESULT (WINAPI *Freeze)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *Unfreeze)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *BeginEditCollection)(T_ITextDocument2Old *);
    HRESULT (WINAPI *EndEditCollection)(T_ITextDocument2Old *);
    HRESULT (WINAPI *Undo)(T_ITextDocument2Old *, LONG, LONG *);
    HRESULT (WINAPI *Redo)(T_ITextDocument2Old *, LONG, LONG *);
    HRESULT (WINAPI *Range)(T_ITextDocument2Old *, LONG, LONG, void **);
    HRESULT (WINAPI *RangeFromPoint)(T_ITextDocument2Old *, LONG, LONG, void **);
    /* ITextDocument2Old (26..45) */
    HRESULT (WINAPI *AttachMsgFilter)(T_ITextDocument2Old *, IUnknown *);
    HRESULT (WINAPI *SetEffectColor)(T_ITextDocument2Old *, LONG, DWORD);
    HRESULT (WINAPI *GetEffectColor)(T_ITextDocument2Old *, LONG, DWORD *);
    HRESULT (WINAPI *GetCaretType)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *SetCaretType)(T_ITextDocument2Old *, LONG);
    HRESULT (WINAPI *GetImmContext)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *ReleaseImmContext)(T_ITextDocument2Old *, LONG);
    HRESULT (WINAPI *GetPreferredFont)(T_ITextDocument2Old *, LONG, LONG, LONG, LONG, LONG, BSTR *, LONG *, LONG *);
    HRESULT (WINAPI *GetNotificationMode)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *SetNotificationMode)(T_ITextDocument2Old *, LONG);
    HRESULT (WINAPI *GetClientRect)(T_ITextDocument2Old *, LONG, LONG *, LONG *, LONG *, LONG *);
    HRESULT (WINAPI *GetSelectionEx)(T_ITextDocument2Old *, void **);
    HRESULT (WINAPI *GetWindow)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *GetFEFlags)(T_ITextDocument2Old *, LONG *);
    HRESULT (WINAPI *UpdateWindow)(T_ITextDocument2Old *);
    HRESULT (WINAPI *CheckTextLimit)(T_ITextDocument2Old *, LONG, LONG *);
} T_ITextDocument2OldVtbl;
struct T_ITextDocument2Old { const T_ITextDocument2OldVtbl *lpVtbl; };

static void test_richedit_tom_probes(void *ro_page)
{
    HMODULE re = LoadLibraryW(L"msftedit.dll");
    CHECK(re != NULL, "LoadLibrary(msftedit)");
    if (!re) return;
    HWND hw = CreateWindowW(L"RICHEDIT50W", L"abc", WS_OVERLAPPEDWINDOW, 0, 0, 120, 60, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindow(RICHEDIT50W)");
    if (!hw) return;

    IUnknown *ole = NULL;
    SendMessageW(hw, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole);
    CHECK(ole != NULL, "EM_GETOLEINTERFACE");
    if (ole) {
        T_ITextDocument2Old *doc = NULL;
        HRESULT hr = ole->lpVtbl->QueryInterface(ole, &T_IID_ITextDocument2Old, (void **)&doc);
        CHECK(hr == S_OK && doc != NULL, "QI(ITextDocument2Old) hr=%#lx", (unsigned long)hr);
        if (doc) {
            void *bad = (void *)(uintptr_t)0x1234;
            LONG ok_v = 77;
            CHECK(doc->lpVtbl->GetEffectColor(doc, 0, (DWORD *)ro_page) == E_INVALIDARG, "GetEffectColor RO");
            CHECK(doc->lpVtbl->GetEffectColor(doc, 0, (DWORD *)bad) == E_INVALIDARG, "GetEffectColor bad");
            CHECK(doc->lpVtbl->GetCaretType(doc, (LONG *)ro_page) == E_INVALIDARG, "GetCaretType RO");
            CHECK(doc->lpVtbl->GetImmContext(doc, (LONG *)ro_page) == E_INVALIDARG, "GetImmContext RO");
            CHECK(doc->lpVtbl->GetNotificationMode(doc, (LONG *)ro_page) == E_INVALIDARG, "GetNotificationMode RO");
            CHECK(doc->lpVtbl->GetClientRect(doc, 0, &ok_v, (LONG *)ro_page, &ok_v, &ok_v) == E_INVALIDARG && ok_v == 77,
                  "GetClientRect partial RO must not clobber earlier out");
            CHECK(doc->lpVtbl->GetWindow(doc, (LONG *)ro_page) == E_INVALIDARG, "GetWindow RO");
            CHECK(doc->lpVtbl->GetFEFlags(doc, (LONG *)ro_page) == E_INVALIDARG, "GetFEFlags RO");
            CHECK(doc->lpVtbl->CheckTextLimit(doc, 10, (LONG *)ro_page) == E_INVALIDARG, "CheckTextLimit RO");
            CHECK(doc->lpVtbl->GetName(doc, (BSTR *)ro_page) == E_INVALIDARG, "GetName RO");
            CHECK(doc->lpVtbl->GetSelection(doc, (void **)ro_page) == E_INVALIDARG, "GetSelection RO");
            CHECK(doc->lpVtbl->GetStoryCount(doc, (LONG *)ro_page) == E_INVALIDARG, "GetStoryCount RO");
            CHECK(doc->lpVtbl->GetSaved(doc, (LONG *)ro_page) == E_INVALIDARG, "GetSaved RO");
            CHECK(doc->lpVtbl->GetDefaultTabStop(doc, (float *)ro_page) == E_INVALIDARG, "GetDefaultTabStop RO");
            CHECK(doc->lpVtbl->Freeze(doc, (LONG *)ro_page) == E_INVALIDARG, "Freeze RO");
            CHECK(doc->lpVtbl->Unfreeze(doc, (LONG *)ro_page) == E_INVALIDARG, "Unfreeze RO");
            CHECK(doc->lpVtbl->Undo(doc, 1, (LONG *)ro_page) == E_INVALIDARG, "Undo RO");
            CHECK(doc->lpVtbl->Redo(doc, 1, (LONG *)ro_page) == E_INVALIDARG, "Redo RO");
            CHECK(doc->lpVtbl->Range(doc, 0, 1, (void **)ro_page) == E_INVALIDARG, "Range RO");

            /* Valid call sanity */
            LONG wnd_l = 0;
            CHECK(doc->lpVtbl->GetWindow(doc, &wnd_l) == S_OK && wnd_l == (LONG)(INT_PTR)hw, "GetWindow valid");
            doc->lpVtbl->Release(doc);
        }
        ole->lpVtbl->Release(ole);
    }
    DestroyWindow(hw);
}

/* ============================================================================
 * 7. H31-WGD-09 + H31-WGD-06: Magnification > 4096 filter list & trayicon
 * ============================================================================ */
static void test_mag_and_trayicon(void)
{
    HMODULE mag = LoadLibraryW(L"magnification.dll");
    CHECK(mag != NULL, "LoadLibrary(magnification)");
    if (mag) {
        typedef BOOL (WINAPI *pMagInit)(void);
        typedef BOOL (WINAPI *pMagSetFlt)(HWND, DWORD, int, HWND *);
        typedef int  (WINAPI *pMagGetFlt)(HWND, DWORD *, int, HWND *);
        pMagInit pInit = (pMagInit)(void *)GetProcAddress(mag, "MagInitialize");
        pMagInit pUninit = (pMagInit)(void *)GetProcAddress(mag, "MagUninitialize");
        pMagSetFlt pSet = (pMagSetFlt)(void *)GetProcAddress(mag, "MagSetWindowFilterList");
        pMagGetFlt pGet = (pMagGetFlt)(void *)GetProcAddress(mag, "MagGetWindowFilterList");
        CHECK(pInit && pUninit && pSet && pGet, "magnification exports");
        if (pInit && pUninit && pSet && pGet && pInit()) {
            HWND host = CreateWindowW(L"STATIC", L"h", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
            HWND mw = CreateWindowW(L"Magnifier", L"m", WS_CHILD, 0, 0, 80, 80, host, NULL, GetModuleHandleW(NULL), NULL);
            CHECK(mw != NULL, "CreateWindow(Magnifier)");
            if (mw) {
                const int N = 5000; /* > old artificial 4096 cap */
                HWND *in = (HWND *)calloc((size_t)N, sizeof(HWND));
                HWND *out = (HWND *)calloc((size_t)N, sizeof(HWND));
                CHECK(in && out, "alloc 5000 HWND arrays");
                if (in && out) {
                    for (int i = 0; i < N; i++) in[i] = (HWND)(uintptr_t)(0x10000 + i * 4);
                    CHECK(pSet(mw, 0 /* MW_FILTERMODE_EXCLUDE */, N, in),
                          "MagSetWindowFilterList(5000) err=%lu", GetLastError());
                    DWORD mode = 99;
                    int total = pGet(mw, &mode, 0, NULL);
                    CHECK(total == N && mode == 0, "MagGetWindowFilterList count=%d mode=%lu", total, (unsigned long)mode);
                    int got = pGet(mw, &mode, N, out);
                    CHECK(got == N && out[0] == in[0] && out[N - 1] == in[N - 1],
                          "MagGetWindowFilterList readback got=%d", got);
                    /* Huge/overflow count must fail cleanly (never std::abort) */
                    CHECK(!pSet(mw, 0, 0x7fffffff, NULL), "MagSetWindowFilterList huge count");
                }
                free(in);
                free(out);
                DestroyWindow(mw);
            }
            if (host) DestroyWindow(host);
            pUninit();
        }
    }

    /* TrayIcon init_names dynamic GetModuleFileNameW sanity */
    HWND tw = CreateWindowW(L"STATIC", L"t", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (tw) {
        NOTIFYICONDATAW d;
        memset(&d, 0, sizeof(d));
        d.cbSize = sizeof(d);
        d.hWnd = tw;
        d.uID = 1;
        d.uFlags = NIF_MESSAGE;
        d.uCallbackMessage = WM_APP + 7;
        /* Without a D-Bus SNI watcher this returns FALSE after running init_names() cleanly */
        (void)Shell_NotifyIconW(NIM_ADD, &d);
        CHECK(1, "Shell_NotifyIconW init_names ran cleanly");
        DestroyWindow(tw);
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL, "VirtualAlloc RO page");
    if (ro_page) {
        DWORD oldp = 0;
        VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    }

    test_propsheet_seh();
    test_oledrag_seh_and_shortwrite();
    if (ro_page) {
        test_dcomp_rollback(ro_page);
        test_uxtheme_rollback(ro_page);
        test_cursoricon_rollback(ro_page);
        test_richedit_tom_probes(ro_page);
    }
    test_mag_and_trayicon();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H31_PROPSH_OLE_UI_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H31_PROPSH_OLE_UI_1440 OK\n");
    return 0;
}
