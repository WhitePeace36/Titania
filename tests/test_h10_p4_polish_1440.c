/*
 * Hunt-10 Phase 4 polish regression test (7 verified review follow-up bugs):
 *   1. H10G-6-SIB      (src/dwrite.cpp): CreateCustomFontCollection guest COM probes / CallOut / UnwindUndo
 *   2. H10U-2-P4a      (src/comdlg.cpp): DialogBase::Show/Close tt_undo_left() after __builtin_longjmp escape
 *   3. H10U-2-P4b      (src/comdlg.cpp): local Pin / snap_events() / IFileDialogControlEvents UnwindUndo on longjmp
 *   4. H10U-3-P4a      (src/richedit.cpp): re_ole_draw COM probing / AppCall / UnwindUndo
 *   5. H10U-3-P4b      (src/richedit.cpp): ole_InsertObject / ole_GetClipboardData pin iface->outer
 *   6. H10G-13-P4-LOC  (src/dwrite_analysis.cpp, src/dwrite_text.cpp): probed locale reads
 *   7. H10G-14-P4-WICLOCK (src/d2d1_target.cpp): wb->AddRef() off FLock + AppCall; ignore unprobed *lk on FAILED(hr)
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <commdlg.h>
#include <objbase.h>
#include <shobjidl.h>
#include <richedit.h>
#include <richole.h>
#include <ole2.h>
#include <d2d1.h>
#include <dwrite_3.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
    } \
} while (0)

#define TEST_SEH_CODE 0xE0144042u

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

static void *g_noaccess = NULL;

/* =========================================================================
 * 1. H10G-6-SIB: IDWriteFactory::CreateCustomFontCollection
 * ========================================================================= */
typedef struct {
    IDWriteFontFileEnumeratorVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0=bad file, 1=throw MoveNext */
    int step;
} MockFontEnum;

static HRESULT WINAPI mfe_qi(IDWriteFontFileEnumerator *This, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = This;
    InterlockedIncrement(&((MockFontEnum *)This)->refs);
    return S_OK;
}
static ULONG WINAPI mfe_addref(IDWriteFontFileEnumerator *This)
{
    return (ULONG)InterlockedIncrement(&((MockFontEnum *)This)->refs);
}
static ULONG WINAPI mfe_release(IDWriteFontFileEnumerator *This)
{
    return (ULONG)InterlockedDecrement(&((MockFontEnum *)This)->refs);
}
static HRESULT WINAPI mfe_movenext(IDWriteFontFileEnumerator *This, BOOL *has)
{
    MockFontEnum *m = (MockFontEnum *)This;
    if (m->mode == 1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (m->step == 0) {
        m->step = 1;
        *has = TRUE;
        return S_OK;
    }
    *has = FALSE;
    return S_OK;
}
static HRESULT WINAPI mfe_getfile(IDWriteFontFileEnumerator *This, IDWriteFontFile **file)
{
    (void)This;
    *file = (IDWriteFontFile *)g_noaccess;
    return S_OK;
}
static IDWriteFontFileEnumeratorVtbl g_mfe_vtbl = {
    mfe_qi, mfe_addref, mfe_release, mfe_movenext, mfe_getfile
};

typedef struct {
    IDWriteFontCollectionLoaderVtbl *lpVtbl;
    LONG refs;
    int mode; /* 0=E_FAIL+garbage, 1=S_OK+bad_en, 2=valid en (bad file), 3=throw, 4=valid en (throw MoveNext) */
    MockFontEnum *en;
} MockCollLoader;

static HRESULT WINAPI mcl_qi(IDWriteFontCollectionLoader *This, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = This;
    InterlockedIncrement(&((MockCollLoader *)This)->refs);
    return S_OK;
}
static ULONG WINAPI mcl_addref(IDWriteFontCollectionLoader *This)
{
    return (ULONG)InterlockedIncrement(&((MockCollLoader *)This)->refs);
}
static ULONG WINAPI mcl_release(IDWriteFontCollectionLoader *This)
{
    return (ULONG)InterlockedDecrement(&((MockCollLoader *)This)->refs);
}
static HRESULT WINAPI mcl_create_enum(IDWriteFontCollectionLoader *This, IDWriteFactory *f,
                                      const void *key, UINT32 size, IDWriteFontFileEnumerator **out)
{
    MockCollLoader *m = (MockCollLoader *)This;
    (void)f; (void)key; (void)size;
    if (m->mode == 0) {
        *out = (IDWriteFontFileEnumerator *)g_noaccess;
        return E_FAIL;
    }
    if (m->mode == 1) {
        *out = (IDWriteFontFileEnumerator *)g_noaccess;
        return S_OK;
    }
    if (m->mode == 3) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    m->en->refs = 1;
    m->en->step = 0;
    m->en->mode = (m->mode == 4) ? 1 : 0;
    *out = (IDWriteFontFileEnumerator *)m->en;
    return S_OK;
}
static IDWriteFontCollectionLoaderVtbl g_mcl_vtbl = {
    mcl_qi, mcl_addref, mcl_release, mcl_create_enum
};

struct dw_ccfc_ctx {
    IDWriteFactory *fac;
    MockCollLoader *ldr;
    IDWriteFontCollection *coll;
    HRESULT hr;
};
static void dw_ccfc_thunk(void *arg)
{
    struct dw_ccfc_ctx *c = (struct dw_ccfc_ctx *)arg;
    c->hr = IDWriteFactory_CreateCustomFontCollection(c->fac, (IDWriteFontCollectionLoader *)c->ldr, NULL, 0, &c->coll);
}

static void test_h10g_6_sib(IDWriteFactory *fac)
{
    MockFontEnum en = { &g_mfe_vtbl, 0, 0, 0 };
    MockCollLoader ldr = { &g_mcl_vtbl, 1, 0, &en };
    HRESULT hr = IDWriteFactory_RegisterFontCollectionLoader(fac, (IDWriteFontCollectionLoader *)&ldr);
    CHECK(hr == S_OK, "H10G-6-SIB: RegisterFontCollectionLoader hr=%#lx", (unsigned long)hr);
    if (hr != S_OK) return;

    /* 1a: unmapped out pointer */
    hr = IDWriteFactory_CreateCustomFontCollection(fac, (IDWriteFontCollectionLoader *)&ldr, NULL, 0,
                                                   (IDWriteFontCollection **)g_noaccess);
    CHECK(hr == E_INVALIDARG, "H10G-6-SIB 1a: unmapped out hr=%#lx", (unsigned long)hr);

    /* 1b: E_FAIL with garbage *en */
    IDWriteFontCollection *coll = NULL;
    ldr.mode = 0;
    hr = IDWriteFactory_CreateCustomFontCollection(fac, (IDWriteFontCollectionLoader *)&ldr, NULL, 0, &coll);
    CHECK(hr == E_FAIL && coll == NULL, "H10G-6-SIB 1b: E_FAIL+garbage hr=%#lx coll=%p", (unsigned long)hr, (void *)coll);

    /* 1c: S_OK with unmapped *en */
    ldr.mode = 1;
    hr = IDWriteFactory_CreateCustomFontCollection(fac, (IDWriteFontCollectionLoader *)&ldr, NULL, 0, &coll);
    CHECK(hr == E_INVALIDARG && coll == NULL, "H10G-6-SIB 1c: S_OK+bad_en hr=%#lx coll=%p", (unsigned long)hr, (void *)coll);

    /* 1d: valid en returning unmapped *file */
    ldr.mode = 2;
    hr = IDWriteFactory_CreateCustomFontCollection(fac, (IDWriteFontCollectionLoader *)&ldr, NULL, 0, &coll);
    CHECK(hr == S_OK && coll != NULL, "H10G-6-SIB 1d: bad file hr=%#lx coll=%p", (unsigned long)hr, (void *)coll);
    CHECK(en.refs == 0, "H10G-6-SIB 1d: en.refs=%ld", (long)en.refs);
    if (coll) IDWriteFontCollection_Release(coll);

    /* 1e: SEH throw in CreateEnumeratorFromKey must release loader ref */
    LONG before_refs = ldr.refs;
    ldr.mode = 3;
    struct dw_ccfc_ctx ctx = { fac, &ldr, NULL, S_OK };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(dw_ccfc_thunk, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H10G-6-SIB 1e: caught=%d code=%#lx", caught, (unsigned long)sn.code);
    CHECK(ldr.refs == before_refs, "H10G-6-SIB 1e: loader ref leaked before=%ld after=%ld", (long)before_refs, (long)ldr.refs);

    /* 1f: SEH throw in MoveNext must release enumerator ref */
    ldr.mode = 4;
    memset(&sn, 0, sizeof(sn));
    caught = seh_call(dw_ccfc_thunk, &ctx, &sn);
    CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H10G-6-SIB 1f: caught=%d code=%#lx", caught, (unsigned long)sn.code);
    CHECK(en.refs == 0, "H10G-6-SIB 1f: en ref leaked refs=%ld", (long)en.refs);

    hr = IDWriteFactory_UnregisterFontCollectionLoader(fac, (IDWriteFontCollectionLoader *)&ldr);
    CHECK(hr == S_OK && ldr.refs == 1, "H10G-6-SIB: Unregister hr=%#lx refs=%ld", (unsigned long)hr, (long)ldr.refs);
}

/* =========================================================================
 * 2 & 3. H10U-2-P4a & H10U-2-P4b: comdlg.cpp tt_undo_left & UnwindUndo
 * ========================================================================= */
static void *g_bjb[5];
static jmp_buf g_cd_jb;

typedef struct MockFdEv MockFdEv;
struct MockFdEv {
    IFileDialogEventsVtbl *lpVtbl;
    IFileDialogControlEventsVtbl *ctrl_vtbl;
    LONG refs;
    int mode; /* 0=close cancel, 1=__builtin_longjmp, 2=send push btn -> longjmp in OnButtonClicked, 3=send CBN_SELCHANGE -> longjmp in OnTypeChange */
    HWND saved_hwnd;
    int throw_on_addref_after; /* >0: RaiseException when refs exceeds this */
};

static HRESULT WINAPI mfde_qi(IFileDialogEvents *This, REFIID iid, void **out)
{
    MockFdEv *m = (MockFdEv *)This;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IFileDialogEvents)) {
        *out = &m->lpVtbl;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IFileDialogControlEvents)) {
        *out = &m->ctrl_vtbl;
        InterlockedIncrement(&m->refs);
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mfde_addref(IFileDialogEvents *This)
{
    MockFdEv *m = (MockFdEv *)This;
    if (m->throw_on_addref_after && m->refs >= m->throw_on_addref_after)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mfde_release(IFileDialogEvents *This)
{
    return (ULONG)InterlockedDecrement(&((MockFdEv *)This)->refs);
}
static HRESULT WINAPI mfde_onfileok(IFileDialogEvents *This, IFileDialog *pfd) { (void)This; (void)pfd; return S_OK; }
static HRESULT WINAPI mfde_onfcg(IFileDialogEvents *This, IFileDialog *pfd, IShellItem *psi) { (void)This; (void)pfd; (void)psi; return S_OK; }
static HRESULT WINAPI mfde_onfc(IFileDialogEvents *This, IFileDialog *pfd)
{
    MockFdEv *m = (MockFdEv *)This;
    if (m->mode == 0) {
        IFileDialog_Close(pfd, HRESULT_FROM_WIN32(ERROR_CANCELLED));
        return S_OK;
    }
    if (m->mode == 1) {
        IOleWindow *ow = NULL;
        if (IFileDialog_QueryInterface(pfd, &IID_IOleWindow, (void **)&ow) == S_OK && ow) {
            IOleWindow_GetWindow(ow, &m->saved_hwnd);
            IOleWindow_Release(ow);
        }
        __builtin_longjmp(g_bjb, 1);
    }
    if (m->mode == 2 || m->mode == 3) {
        IOleWindow *ow = NULL;
        HWND hw = NULL;
        if (IFileDialog_QueryInterface(pfd, &IID_IOleWindow, (void **)&ow) == S_OK && ow) {
            IOleWindow_GetWindow(ow, &hw);
            IOleWindow_Release(ow);
        }
        if (hw && m->mode == 2) {
            SendMessageW(hw, WM_COMMAND, MAKEWPARAM(1001, BN_CLICKED), 0);
        } else if (hw && m->mode == 3) {
            HWND cb = FindWindowExW(hw, NULL, L"ComboBox", NULL);
            if (cb) {
                SendMessageW(cb, CB_SETCURSEL, 1, 0);
                SendMessageW(hw, WM_COMMAND, MAKEWPARAM(0, CBN_SELCHANGE), (LPARAM)cb);
            }
        }
        IFileDialog_Close(pfd, HRESULT_FROM_WIN32(ERROR_CANCELLED));
    }
    return S_OK;
}
static HRESULT WINAPI mfde_onsel(IFileDialogEvents *This, IFileDialog *pfd) { (void)This; (void)pfd; return S_OK; }
static HRESULT WINAPI mfde_onshare(IFileDialogEvents *This, IFileDialog *pfd, IShellItem *psi, FDE_SHAREVIOLATION_RESPONSE *r)
{ (void)This; (void)pfd; (void)psi; if (r) *r = FDESVR_DEFAULT; return S_OK; }
static HRESULT WINAPI mfde_ontype(IFileDialogEvents *This, IFileDialog *pfd)
{
    MockFdEv *m = (MockFdEv *)This;
    (void)pfd;
    if (m->mode == 3) longjmp(g_cd_jb, 1);
    return S_OK;
}
static HRESULT WINAPI mfde_onover(IFileDialogEvents *This, IFileDialog *pfd, IShellItem *psi, FDE_OVERWRITE_RESPONSE *r)
{ (void)This; (void)pfd; (void)psi; if (r) *r = FDEOR_DEFAULT; return S_OK; }

static IFileDialogEventsVtbl g_mfde_vtbl = {
    mfde_qi, mfde_addref, mfde_release,
    mfde_onfileok, mfde_onfcg, mfde_onfc, mfde_onsel, mfde_onshare, mfde_ontype, mfde_onover
};

static MockFdEv *mfce_base(IFileDialogControlEvents *This)
{
    return (MockFdEv *)((char *)This - offsetof(MockFdEv, ctrl_vtbl));
}
static HRESULT WINAPI mfce_qi(IFileDialogControlEvents *This, REFIID iid, void **out) { return mfde_qi((IFileDialogEvents *)mfce_base(This), iid, out); }
static ULONG WINAPI mfce_addref(IFileDialogControlEvents *This) { return mfde_addref((IFileDialogEvents *)mfce_base(This)); }
static ULONG WINAPI mfce_release(IFileDialogControlEvents *This) { return mfde_release((IFileDialogEvents *)mfce_base(This)); }
static HRESULT WINAPI mfce_item(IFileDialogControlEvents *This, IFileDialogCustomize *pfdc, DWORD cid, DWORD iid)
{ (void)This; (void)pfdc; (void)cid; (void)iid; return S_OK; }
static HRESULT WINAPI mfce_btn(IFileDialogControlEvents *This, IFileDialogCustomize *pfdc, DWORD cid)
{
    (void)This; (void)pfdc; (void)cid;
    longjmp(g_cd_jb, 1);
}
static HRESULT WINAPI mfce_chk(IFileDialogControlEvents *This, IFileDialogCustomize *pfdc, DWORD cid, BOOL chk)
{ (void)This; (void)pfdc; (void)cid; (void)chk; return S_OK; }
static HRESULT WINAPI mfce_act(IFileDialogControlEvents *This, IFileDialogCustomize *pfdc, DWORD cid)
{ (void)This; (void)pfdc; (void)cid; return S_OK; }

static IFileDialogControlEventsVtbl g_mfce_vtbl = {
    mfce_qi, mfce_addref, mfce_release, mfce_item, mfce_btn, mfce_chk, mfce_act
};

static __attribute__((noinline)) void call_show_bjb(IFileOpenDialog *dlg)
{
    IFileOpenDialog_Show(dlg, NULL);
}
static __attribute__((noinline)) void call_show_lj(IFileOpenDialog *dlg)
{
    IFileOpenDialog_Show(dlg, NULL);
}

static UINT_PTR CALLBACK ofn_lj_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (msg == WM_INITDIALOG) {
        PostMessageW(GetParent(hdlg), WM_COMMAND, MAKEWPARAM(IDOK, BN_CLICKED), 0);
        return 1;
    }
    if (msg == WM_NOTIFY && lp) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->code == CDN_FILEOK) longjmp(g_cd_jb, 1);
    }
    return 0;
}
static __attribute__((noinline)) void call_ofn_lj(OPENFILENAMEW *ofn)
{
    GetOpenFileNameW(ofn);
}

static void call_show_seh_thunk(void *arg)
{
    IFileOpenDialog_Show((IFileOpenDialog *)arg, NULL);
}

static void test_h10u_2_p4(void)
{
    /* H10U-2-P4a: __builtin_longjmp escape from Show() -> Close(), Show(), Customize, & wndproc must call tt_undo_left() */
    IFileOpenDialog *dlg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&dlg);
    CHECK(hr == S_OK && dlg, "H10U-2-P4a: CoCreateInstance hr=%#lx", (unsigned long)hr);
    if (dlg) {
        IFileDialogCustomize *cust = NULL;
        if (IFileOpenDialog_QueryInterface(dlg, &IID_IFileDialogCustomize, (void **)&cust) == S_OK && cust) {
            IFileDialogCustomize_AddEditBox(cust, 1002, L"init");
        }
        MockFdEv ev = { &g_mfde_vtbl, &g_mfce_vtbl, 1, 1, NULL, 0 };
        DWORD cookie = 0;
        hr = IFileOpenDialog_Advise(dlg, (IFileDialogEvents *)&ev, &cookie);
        CHECK(hr == S_OK, "H10U-2-P4a: Advise hr=%#lx", (unsigned long)hr);

        /* 2a: __builtin_longjmp out, then Close() -> Show() */
        volatile int jumped = 0;
        if (__builtin_setjmp(g_bjb) == 0) call_show_bjb(dlg);
        else jumped = 1;
        CHECK(jumped == 1, "H10U-2-P4a 2a: __builtin_longjmp fired");
        hr = IFileOpenDialog_Close(dlg, S_OK);
        CHECK(hr == S_OK, "H10U-2-P4a 2a: Close hr=%#lx", (unsigned long)hr);
        ev.mode = 0;
        hr = IFileOpenDialog_Show(dlg, NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "H10U-2-P4a 2a: post-Close Show hr=%#lx (expected CANCELLED, not E_UNEXPECTED)", (unsigned long)hr);

        /* 2b: __builtin_longjmp out, then Show() directly without Close() */
        ev.mode = 1;
        jumped = 0;
        if (__builtin_setjmp(g_bjb) == 0) call_show_bjb(dlg);
        else jumped = 1;
        CHECK(jumped == 1, "H10U-2-P4a 2b: __builtin_longjmp fired");
        ev.mode = 0;
        hr = IFileOpenDialog_Show(dlg, NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "H10U-2-P4a 2b: direct Show hr=%#lx (expected CANCELLED, not E_UNEXPECTED)", (unsigned long)hr);

        /* 2c (review finding #1): __builtin_longjmp out with saved hwnd -> SendMessageW to saved hwnd must not UAF StatePin */
        ev.mode = 1;
        ev.saved_hwnd = NULL;
        jumped = 0;
        if (__builtin_setjmp(g_bjb) == 0) call_show_bjb(dlg);
        else jumped = 1;
        CHECK(jumped == 1 && ev.saved_hwnd != NULL, "H10U-2-P4a 2c: saved_hwnd=%p", (void *)ev.saved_hwnd);
        if (ev.saved_hwnd)
            SendMessageW(ev.saved_hwnd, WM_COMMAND, MAKEWPARAM(IDOK, 0), 0);
        CHECK(ev.saved_hwnd == NULL || !IsWindow(ev.saved_hwnd), "H10U-2-P4a 2c: saved_hwnd destroyed by tt_undo_left()");
        ev.mode = 0;
        hr = IFileOpenDialog_Show(dlg, NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "H10U-2-P4a 2c: Show after wndproc tt_undo_left hr=%#lx", (unsigned long)hr);

        /* 2d (review finding #2): __builtin_longjmp out -> IFileDialogCustomize::SetEditBoxText calls tt_undo_left() */
        if (cust) {
            ev.mode = 1;
            jumped = 0;
            if (__builtin_setjmp(g_bjb) == 0) call_show_bjb(dlg);
            else jumped = 1;
            CHECK(jumped == 1, "H10U-2-P4a 2d: __builtin_longjmp fired");
            hr = IFileDialogCustomize_SetEditBoxText(cust, 1002, L"after");
            CHECK(hr == S_OK, "H10U-2-P4a 2d: SetEditBoxText hr=%#lx", (unsigned long)hr);
            WCHAR *ebtxt = NULL;
            hr = IFileDialogCustomize_GetEditBoxText(cust, 1002, &ebtxt);
            CHECK(hr == S_OK && ebtxt && wcscmp(ebtxt, L"after") == 0, "H10U-2-P4a 2d: GetEditBoxText hr=%#lx", (unsigned long)hr);
            if (ebtxt) CoTaskMemFree(ebtxt);
            ev.mode = 0;
            hr = IFileOpenDialog_Show(dlg, NULL);
            CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "H10U-2-P4a 2d: Show after Customize hr=%#lx", (unsigned long)hr);
            IFileDialogCustomize_Release(cust);
        }

        IFileOpenDialog_Unadvise(dlg, cookie);
        CHECK(ev.refs == 1, "H10U-2-P4a: ev.refs=%ld", (long)ev.refs);
        IFileOpenDialog_Release(dlg);
    }

    /* H10U-2-P4b 3d (review finding #3): throw in 2nd listener AddRef during fill_events must not leak 1st listener */
    dlg = NULL;
    hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&dlg);
    if (hr == S_OK && dlg) {
        MockFdEv ev1 = { &g_mfde_vtbl, &g_mfce_vtbl, 1, 0, NULL, 0 };
        MockFdEv ev2 = { &g_mfde_vtbl, &g_mfce_vtbl, 1, 0, NULL, 2 }; /* Advise takes ref to 2; Show fill_events AddRef throws */
        DWORD c1 = 0, c2 = 0;
        IFileOpenDialog_Advise(dlg, (IFileDialogEvents *)&ev1, &c1);
        IFileOpenDialog_Advise(dlg, (IFileDialogEvents *)&ev2, &c2);
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(call_show_seh_thunk, dlg, &sn);
        CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H10U-2-P4b 3d: caught=%d code=%#lx", caught, (unsigned long)sn.code);
        IFileOpenDialog_Unadvise(dlg, c1);
        IFileOpenDialog_Unadvise(dlg, c2);
        CHECK(ev1.refs == 1, "H10U-2-P4b 3d: ev1 ref leaked during partial fill_events (refs=%ld)", (long)ev1.refs);
        CHECK(ev2.refs == 1, "H10U-2-P4b 3d: ev2 refs=%ld", (long)ev2.refs);
        IFileOpenDialog_Release(dlg);
    }

    /* H10U-2-P4b 3a: longjmp out of OnButtonClicked must not leak snap_events() or IFileDialogControlEvents */
    dlg = NULL;
    hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&dlg);
    if (hr == S_OK && dlg) {
        IFileDialogCustomize *cust = NULL;
        if (IFileOpenDialog_QueryInterface(dlg, &IID_IFileDialogCustomize, (void **)&cust) == S_OK && cust) {
            IFileDialogCustomize_AddPushButton(cust, 1001, L"TestBtn");
            IFileDialogCustomize_Release(cust);
        }
        MockFdEv ev = { &g_mfde_vtbl, &g_mfce_vtbl, 1, 2, NULL, 0 };
        DWORD cookie = 0;
        IFileOpenDialog_Advise(dlg, (IFileDialogEvents *)&ev, &cookie);
        volatile int jumped = 0;
        if (setjmp(g_cd_jb) == 0) call_show_lj(dlg);
        else jumped = 1;
        CHECK(jumped == 1, "H10U-2-P4b 3a: OnButtonClicked longjmp fired");
        IFileOpenDialog_Unadvise(dlg, cookie);
        CHECK(ev.refs == 1, "H10U-2-P4b 3a: ev.refs=%ld (expected 1, leaked snap_events/ce)", (long)ev.refs);
        IFileOpenDialog_Release(dlg);
    }

    /* H10U-2-P4b 3b: longjmp out of OnTypeChange must not leak snap_events() */
    dlg = NULL;
    hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&dlg);
    if (hr == S_OK && dlg) {
        COMDLG_FILTERSPEC specs[2] = { { L"Text", L"*.txt" }, { L"All", L"*.*" } };
        IFileOpenDialog_SetFileTypes(dlg, 2, specs);
        IFileOpenDialog_SetFileTypeIndex(dlg, 1);
        MockFdEv ev = { &g_mfde_vtbl, &g_mfce_vtbl, 1, 3, NULL, 0 };
        DWORD cookie = 0;
        IFileOpenDialog_Advise(dlg, (IFileDialogEvents *)&ev, &cookie);
        volatile int jumped = 0;
        if (setjmp(g_cd_jb) == 0) call_show_lj(dlg);
        else jumped = 1;
        CHECK(jumped == 1, "H10U-2-P4b 3b: OnTypeChange longjmp fired");
        IFileOpenDialog_Unadvise(dlg, cookie);
        CHECK(ev.refs == 1, "H10U-2-P4b 3b: ev.refs=%ld (expected 1, leaked snap_events)", (long)ev.refs);
        IFileOpenDialog_Release(dlg);
    }

    /* H10U-2-P4b 3c: longjmp out of CDN_FILEOK inside ofn_headless_wndproc */
    WCHAR file_buf[MAX_PATH] = L"test.txt";
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.lpstrFile = file_buf;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_ENABLEHOOK | OFN_EXPLORER;
    ofn.lpfnHook = ofn_lj_hook;
    volatile int jumped = 0;
    if (setjmp(g_cd_jb) == 0) call_ofn_lj(&ofn);
    else jumped = 1;
    CHECK(jumped == 1, "H10U-2-P4b 3c: CDN_FILEOK longjmp fired");
}

/* =========================================================================
 * 4 & 5. H10U-3-P4a & H10U-3-P4b: richedit.cpp re_ole_draw + outer pinning
 * ========================================================================= */
typedef struct {
    IViewObjectVtbl *lpVtbl;
    LONG refs;
    int throw_on_draw;
} MockViewObj;

static HRESULT WINAPI mvo_qi(IViewObject *This, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = This;
    InterlockedIncrement(&((MockViewObj *)This)->refs);
    return S_OK;
}
static ULONG WINAPI mvo_addref(IViewObject *This) { return (ULONG)InterlockedIncrement(&((MockViewObj *)This)->refs); }
static ULONG WINAPI mvo_release(IViewObject *This) { return (ULONG)InterlockedDecrement(&((MockViewObj *)This)->refs); }
static HRESULT WINAPI mvo_draw(IViewObject *This, DWORD aspect, LONG idx, void *pvAspect, DVTARGETDEVICE *ptd,
                               HDC hic, HDC hdc, LPCRECTL bounds, LPCRECTL wbounds,
                               BOOL (CALLBACK *pfn)(ULONG_PTR), ULONG_PTR dwCont)
{
    MockViewObj *m = (MockViewObj *)This;
    (void)aspect; (void)idx; (void)pvAspect; (void)ptd; (void)hic; (void)hdc; (void)bounds; (void)wbounds; (void)pfn; (void)dwCont;
    if (m->throw_on_draw) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mvo_notimpl(IViewObject *This, ...) { (void)This; return E_NOTIMPL; }
static IViewObjectVtbl g_mvo_vtbl = {
    mvo_qi, mvo_addref, mvo_release, mvo_draw,
    (void *)mvo_notimpl, (void *)mvo_notimpl, (void *)mvo_notimpl, (void *)mvo_notimpl, (void *)mvo_notimpl
};

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_vo_mode; /* 0=bad ptr, 1=valid vo (throw Draw), 2=throw QI */
    MockViewObj *vo;
} MockOleDrawObj;

static HRESULT WINAPI modo_qi(IUnknown *This, REFIID iid, void **out)
{
    MockOleDrawObj *m = (MockOleDrawObj *)This;
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IViewObject)) {
        if (m->qi_vo_mode == 0) {
            *out = g_noaccess;
            return S_OK;
        }
        if (m->qi_vo_mode == 2) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        m->vo->refs = 1;
        m->vo->throw_on_draw = 1;
        *out = m->vo;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI modo_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((MockOleDrawObj *)This)->refs); }
static ULONG WINAPI modo_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((MockOleDrawObj *)This)->refs); }
static IUnknownVtbl g_modo_vtbl = { modo_qi, modo_addref, modo_release };

struct re_paint_ctx { HWND hwnd; HDC dc; };
static void re_paint_thunk(void *arg)
{
    struct re_paint_ctx *c = (struct re_paint_ctx *)arg;
    SendMessageW(c->hwnd, WM_PRINTCLIENT, (WPARAM)c->dc, PRF_CLIENT);
}

/* Custom punkOuter + ITextHost + IRichEditOleCallback for H10U-3-P4b */
typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG addref_calls;
    LONG release_calls;
} MockOuterUnk;

static HRESULT WINAPI mou_qi(IUnknown *This, REFIID iid, void **out) { (void)This; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mou_addref(IUnknown *This)
{
    MockOuterUnk *m = (MockOuterUnk *)This;
    InterlockedIncrement(&m->addref_calls);
    return (ULONG)InterlockedIncrement(&m->refs);
}
static ULONG WINAPI mou_release(IUnknown *This)
{
    MockOuterUnk *m = (MockOuterUnk *)This;
    InterlockedIncrement(&m->release_calls);
    return (ULONG)InterlockedDecrement(&m->refs);
}
static IUnknownVtbl g_mou_vtbl = { mou_qi, mou_addref, mou_release };

typedef struct { void *lpVtbl; } MockTextHost;
static HRESULT WINAPI mth_notimpl(void *This, ...) { (void)This; return E_NOTIMPL; }
static void *g_mth_slots[48];

typedef struct {
    void *lpVtbl;
    LONG refs;
    IRichEditOle *release_ole;
    HWND destroy_hwnd;
} MockReCb;

static HRESULT WINAPI mrcb_qi(void *This, REFIID iid, void **out)
{ (void)iid; if (!out) return E_POINTER; *out = This; InterlockedIncrement(&((MockReCb *)This)->refs); return S_OK; }
static ULONG WINAPI mrcb_addref(void *This) { return (ULONG)InterlockedIncrement(&((MockReCb *)This)->refs); }
static ULONG WINAPI mrcb_release(void *This) { return (ULONG)InterlockedDecrement(&((MockReCb *)This)->refs); }
static HRESULT WINAPI mrcb_notimpl(void *This, ...) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI mrcb_qio(void *This, LPCLSID clsid, LPSTORAGE stg, LONG cp)
{
    MockReCb *m = (MockReCb *)This;
    (void)clsid; (void)stg; (void)cp;
    if (m->release_ole) {
        IRichEditOle *o = m->release_ole;
        m->release_ole = NULL;
        o->lpVtbl->Release(o);
    }
    if (m->destroy_hwnd) {
        HWND h = m->destroy_hwnd;
        m->destroy_hwnd = NULL;
        DestroyWindow(h);
    }
    return S_OK;
}
static HRESULT WINAPI mrcb_gcd(void *This, CHARRANGE *lpchrg, DWORD reco, LPDATAOBJECT *lplpdataobj)
{
    MockReCb *m = (MockReCb *)This;
    (void)lpchrg; (void)reco; (void)lplpdataobj;
    if (m->release_ole) {
        IRichEditOle *o = m->release_ole;
        m->release_ole = NULL;
        o->lpVtbl->Release(o);
    }
    if (m->destroy_hwnd) {
        HWND h = m->destroy_hwnd;
        m->destroy_hwnd = NULL;
        DestroyWindow(h);
    }
    return E_NOTIMPL;
}
static void *g_mrcb_vtbl[14] = {
    mrcb_qi, mrcb_addref, mrcb_release,
    mrcb_notimpl, mrcb_notimpl, mrcb_notimpl,
    mrcb_qio,     /* slot 6: QueryInsertObject */
    mrcb_notimpl, mrcb_notimpl, mrcb_notimpl,
    mrcb_gcd,     /* slot 10: GetClipboardData */
    mrcb_notimpl, mrcb_notimpl, mrcb_notimpl
};

static void test_h10u_3_p4(void)
{
    HMODULE mod = LoadLibraryW(L"msftedit.dll");
    const WCHAR *cls = L"RICHEDIT50W";
    if (!mod) { mod = LoadLibraryW(L"riched20.dll"); cls = L"RichEdit20W"; }
    CHECK(mod != NULL, "H10U-3-P4: LoadLibrary richedit");
    if (!mod) return;

    /* ---- H10U-3-P4a: re_ole_draw ---- */
    HWND hw = CreateWindowW(cls, L"", WS_POPUP | ES_MULTILINE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "H10U-3-P4a: CreateWindowW");
    if (hw) {
        IRichEditOle *ole = NULL;
        SendMessageW(hw, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
        CHECK(ole != NULL, "H10U-3-P4a: EM_GETOLEINTERFACE");
        if (ole) {
            MockViewObj vo = { &g_mvo_vtbl, 0, 1 };
            MockOleDrawObj obj = { &g_modo_vtbl, 1, 0, &vo };
            REOBJECT reo;
            memset(&reo, 0, sizeof(reo));
            reo.cbStruct = sizeof(reo);
            reo.cp = REO_CP_SELECTION;
            reo.poleobj = (LPOLEOBJECT)&obj;
            reo.sizel.cx = 1000;
            reo.sizel.cy = 1000;
            reo.dvaspect = DVASPECT_CONTENT;
            HRESULT hr = ole->lpVtbl->InsertObject(ole, &reo);
            CHECK(hr == S_OK, "H10U-3-P4a: InsertObject hr=%#lx", (unsigned long)hr);

            HDC memdc = CreateCompatibleDC(NULL);
            HBITMAP bmp = CreateCompatibleBitmap(memdc, 64, 64);
            HGDIOBJ old = SelectObject(memdc, bmp);
            struct re_paint_ctx pctx = { hw, memdc };

            /* 4a: QI(IViewObject) returns S_OK with unmapped pointer */
            obj.qi_vo_mode = 0;
            SendMessageW(hw, WM_PRINTCLIENT, (WPARAM)memdc, PRF_CLIENT);
            CHECK(obj.refs == 2, "H10U-3-P4a 4a: bad IViewObject did not crash or leak refs=%ld", (long)obj.refs);

            /* 4b: IViewObject::Draw throws SEH -> vo must be released */
            obj.qi_vo_mode = 1;
            struct seh_node sn = { 0, 0 };
            int caught = seh_call(re_paint_thunk, &pctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H10U-3-P4a 4b: caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(vo.refs == 0, "H10U-3-P4a 4b: vo ref leaked refs=%ld", (long)vo.refs);

            /* 4c: poleobj::QI(IViewObject) throws SEH -> poleobj must not leak */
            obj.qi_vo_mode = 2;
            LONG before = obj.refs;
            memset(&sn, 0, sizeof(sn));
            caught = seh_call(re_paint_thunk, &pctx, &sn);
            CHECK(caught == 1 && sn.code == TEST_SEH_CODE, "H10U-3-P4a 4c: caught=%d code=%#lx", caught, (unsigned long)sn.code);
            CHECK(obj.refs == before, "H10U-3-P4a 4c: poleobj ref leaked before=%ld after=%ld", (long)before, (long)obj.refs);

            SelectObject(memdc, old);
            DeleteObject(bmp);
            DeleteDC(memdc);
            ole->lpVtbl->Release(ole);
        }
        DestroyWindow(hw);
    }

    /* ---- H10U-3-P4b: ole_InsertObject & ole_GetClipboardData pin iface->outer ---- */
    /* 5a: Windowless CreateTextServices with custom punkOuter verifies outer AddRef/Release pinning */
    HRESULT (WINAPI *pCreateTextServices)(IUnknown *, void *, IUnknown **) =
        (HRESULT (WINAPI *)(IUnknown *, void *, IUnknown **))(void *)GetProcAddress(mod, "CreateTextServices");
    CHECK(pCreateTextServices != NULL, "H10U-3-P4b 5a: CreateTextServices export");
    if (pCreateTextServices) {
        for (int i = 0; i < 48; i++) g_mth_slots[i] = (void *)mth_notimpl;
        MockTextHost th = { g_mth_slots };
        MockOuterUnk outer = { &g_mou_vtbl, 1, 0, 0 };
        IUnknown *inner = NULL;
        HRESULT hr = pCreateTextServices((IUnknown *)&outer, &th, &inner);
        CHECK(hr == S_OK && inner != NULL, "H10U-3-P4b 5a: CreateTextServices hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && inner) {
            IRichEditOle *ts_ole = NULL;
            hr = IUnknown_QueryInterface(inner, &IID_IRichEditOle, (void **)&ts_ole);
            CHECK(hr == S_OK && ts_ole != NULL, "H10U-3-P4b 5a: QI IID_IRichEditOle hr=%#lx", (unsigned long)hr);
            if (hr == S_OK && ts_ole) {
                MockViewObj vo = { &g_mvo_vtbl, 0, 0 };
                MockOleDrawObj obj = { &g_modo_vtbl, 1, 0, &vo };
                REOBJECT reo;
                memset(&reo, 0, sizeof(reo));
                reo.cbStruct = sizeof(reo);
                reo.cp = REO_CP_SELECTION;
                reo.poleobj = (LPOLEOBJECT)&obj;
                reo.sizel.cx = 500;
                reo.sizel.cy = 500;
                reo.dvaspect = DVASPECT_CONTENT;

                LONG ar_before = outer.addref_calls;
                LONG refs_before = outer.refs;
                hr = ts_ole->lpVtbl->InsertObject(ts_ole, &reo);
                CHECK(hr == S_OK, "H10U-3-P4b 5a: ts InsertObject hr=%#lx", (unsigned long)hr);
                CHECK(outer.addref_calls > ar_before, "H10U-3-P4b 5a: ole_InsertObject did not pin outer (addrefs %ld->%ld)",
                      (long)ar_before, (long)outer.addref_calls);
                CHECK(outer.refs == refs_before, "H10U-3-P4b 5a: outer refs imbalanced %ld vs %ld",
                      (long)refs_before, (long)outer.refs);

                ar_before = outer.addref_calls;
                refs_before = outer.refs;
                CHARRANGE cr = { 0, 1 };
                IDataObject *dobj = NULL;
                hr = ts_ole->lpVtbl->GetClipboardData(ts_ole, &cr, RECO_COPY, &dobj);
                CHECK(hr == S_OK && dobj != NULL, "H10U-3-P4b 5a: ts GetClipboardData hr=%#lx", (unsigned long)hr);
                CHECK(outer.addref_calls > ar_before, "H10U-3-P4b 5a: ole_GetClipboardData did not pin outer (addrefs %ld->%ld)",
                      (long)ar_before, (long)outer.addref_calls);
                CHECK(outer.refs == refs_before, "H10U-3-P4b 5a: outer refs imbalanced %ld vs %ld",
                      (long)refs_before, (long)outer.refs);
                if (dobj) IDataObject_Release(dobj);
                ts_ole->lpVtbl->Release(ts_ole);
            }
            IUnknown_Release(inner);
        }
    }

    /* 5b: Windowed IRichEditOle dropping last external ref + DestroyWindow inside QueryInsertObject / GetClipboardData */
    for (int pass = 0; pass < 2; pass++) {
        HWND w = CreateWindowW(cls, L"hello", WS_POPUP | ES_MULTILINE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
        if (!w) continue;
        IRichEditOle *ole = NULL;
        SendMessageW(w, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
        if (ole) {
            MockReCb cb = { g_mrcb_vtbl, 1, ole, w };
            SendMessageW(w, EM_SETOLECALLBACK, 0, (LPARAM)&cb);
            if (pass == 0) {
                MockViewObj vo = { &g_mvo_vtbl, 0, 0 };
                MockOleDrawObj obj = { &g_modo_vtbl, 1, 0, &vo };
                REOBJECT reo;
                memset(&reo, 0, sizeof(reo));
                reo.cbStruct = sizeof(reo);
                reo.cp = REO_CP_SELECTION;
                reo.poleobj = (LPOLEOBJECT)&obj;
                reo.sizel.cx = 500;
                reo.sizel.cy = 500;
                HRESULT hr = ole->lpVtbl->InsertObject(ole, &reo);
                CHECK(hr == CO_E_RELEASED, "H10U-3-P4b 5b InsertObject self-release hr=%#lx", (unsigned long)hr);
            } else {
                CHARRANGE cr = { 0, 5 };
                IDataObject *dobj = NULL;
                HRESULT hr = ole->lpVtbl->GetClipboardData(ole, &cr, RECO_COPY, &dobj);
                CHECK(hr == CO_E_RELEASED && dobj == NULL, "H10U-3-P4b 5b GetClipboardData self-release hr=%#lx", (unsigned long)hr);
            }
        }
    }
}

/* =========================================================================
 * 6. H10G-13-P4-LOC: unprobed locale in dwrite_analysis.cpp & dwrite_text.cpp
 * ========================================================================= */
static void test_h10g_13_p4_loc(IDWriteFactory *fac)
{
    IDWriteFontCollection *sys = NULL;
    HRESULT hr = IDWriteFactory_GetSystemFontCollection(fac, &sys, FALSE);
    CHECK(hr == S_OK && sys, "H10G-13-P4-LOC: GetSystemFontCollection hr=%#lx", (unsigned long)hr);
    if (!sys) return;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    if (IDWriteFontCollection_GetFontFamily(sys, 0, &fam) == S_OK && fam) {
        if (IDWriteFontFamily_GetFont(fam, 0, &font) == S_OK && font) {
            IDWriteFont_CreateFontFace(font, &face);
            IDWriteFont_Release(font);
        }
        IDWriteFontFamily_Release(fam);
    }
    IDWriteFontCollection_Release(sys);
    CHECK(face != NULL, "H10G-13-P4-LOC: CreateFontFace");
    if (!face) return;

    IDWriteTextAnalyzer *ta = NULL;
    IDWriteTextAnalyzer2 *ta2 = NULL;
    hr = IDWriteFactory_CreateTextAnalyzer(fac, &ta);
    CHECK(hr == S_OK && ta, "H10G-13-P4-LOC: CreateTextAnalyzer hr=%#lx", (unsigned long)hr);
    if (ta) IDWriteTextAnalyzer_QueryInterface(ta, &IID_IDWriteTextAnalyzer2, (void **)&ta2);
    CHECK(ta2 != NULL, "H10G-13-P4-LOC: QI IDWriteTextAnalyzer2");

    const WCHAR *bad_loc = (const WCHAR *)g_noaccess;
    DWRITE_SCRIPT_ANALYSIS sa = { 25 /* USCRIPT_LATIN */, DWRITE_SCRIPT_SHAPES_DEFAULT };
    UINT16 clusters[4] = { 0 };
    DWRITE_SHAPING_TEXT_PROPERTIES tprops[4];
    UINT16 glyphs[16] = { 0 };
    DWRITE_SHAPING_GLYPH_PROPERTIES gprops[16];
    FLOAT adv[16] = { 0 };
    DWRITE_GLYPH_OFFSET offs[16];
    UINT32 gcount = 0;
    memset(tprops, 0, sizeof(tprops));
    memset(gprops, 0, sizeof(gprops));
    memset(offs, 0, sizeof(offs));

    if (ta) {
        /* Valid NULL and L"en-US" must still succeed */
        hr = IDWriteTextAnalyzer_GetGlyphs(ta, L"A", 1, face, FALSE, FALSE, &sa, L"en-US", NULL, NULL, NULL, 0,
                                           16, clusters, tprops, glyphs, gprops, &gcount);
        CHECK(hr == S_OK && gcount >= 1, "H10G-13-P4-LOC: valid GetGlyphs hr=%#lx n=%u", (unsigned long)hr, (unsigned)gcount);
        hr = IDWriteTextAnalyzer_GetGlyphPlacements(ta, L"A", clusters, tprops, 1, glyphs, gprops, gcount, face,
                                                    16.f, FALSE, FALSE, &sa, NULL, NULL, NULL, 0, adv, offs);
        CHECK(hr == S_OK, "H10G-13-P4-LOC: valid GetGlyphPlacements(NULL) hr=%#lx", (unsigned long)hr);

        /* Bad locale pointer must return E_INVALIDARG without crashing */
        hr = IDWriteTextAnalyzer_GetGlyphs(ta, L"A", 1, face, FALSE, FALSE, &sa, bad_loc, NULL, NULL, NULL, 0,
                                           16, clusters, tprops, glyphs, gprops, &gcount);
        CHECK(hr == E_INVALIDARG, "H10G-13-P4-LOC: bad locale GetGlyphs hr=%#lx", (unsigned long)hr);

        hr = IDWriteTextAnalyzer_GetGlyphPlacements(ta, L"A", clusters, tprops, 1, glyphs, gprops, 1, face,
                                                    16.f, FALSE, FALSE, &sa, bad_loc, NULL, NULL, 0, adv, offs);
        CHECK(hr == E_INVALIDARG, "H10G-13-P4-LOC: bad locale GetGlyphPlacements hr=%#lx", (unsigned long)hr);

        hr = IDWriteTextAnalyzer_GetGdiCompatibleGlyphPlacements(ta, L"A", clusters, tprops, 1, glyphs, gprops, 1, face,
                                                                 16.f, 1.f, NULL, FALSE, FALSE, FALSE, &sa, bad_loc,
                                                                 NULL, NULL, 0, adv, offs);
        CHECK(hr == E_INVALIDARG, "H10G-13-P4-LOC: bad locale GetGdiCompatibleGlyphPlacements hr=%#lx", (unsigned long)hr);
    }

    if (ta2) {
        UINT32 actual = 0;
        DWRITE_FONT_FEATURE_TAG tags[16];
        hr = IDWriteTextAnalyzer2_GetTypographicFeatures(ta2, face, sa, bad_loc, 16, &actual, tags);
        CHECK(hr == E_INVALIDARG, "H10G-13-P4-LOC: bad locale GetTypographicFeatures hr=%#lx", (unsigned long)hr);

        UINT8 applies[4] = { 0 };
        hr = IDWriteTextAnalyzer2_CheckTypographicFeature(ta2, face, sa, bad_loc, DWRITE_FONT_FEATURE_TAG_STANDARD_LIGATURES,
                                                          1, glyphs, applies);
        CHECK(hr == E_INVALIDARG, "H10G-13-P4-LOC: bad locale CheckTypographicFeature hr=%#lx", (unsigned long)hr);

        INT32 coord = 0;
        BOOL exists = FALSE;
        hr = IDWriteTextAnalyzer2_GetBaseline(ta2, face, DWRITE_BASELINE_MINIMUM, FALSE, TRUE, sa, bad_loc, &coord, &exists);
        CHECK(hr == E_INVALIDARG, "H10G-13-P4-LOC: bad locale GetBaseline hr=%#lx", (unsigned long)hr);

        /* Valid locale still works */
        hr = IDWriteTextAnalyzer2_GetTypographicFeatures(ta2, face, sa, L"en-US", 16, &actual, tags);
        CHECK(hr == S_OK || hr == E_NOT_SUFFICIENT_BUFFER, "H10G-13-P4-LOC: valid GetTypographicFeatures hr=%#lx", (unsigned long)hr);
        IDWriteTextAnalyzer2_Release(ta2);
    }
    if (ta) IDWriteTextAnalyzer_Release(ta);

    IDWriteNumberSubstitution *ns = NULL;
    hr = IDWriteFactory_CreateNumberSubstitution(fac, DWRITE_NUMBER_SUBSTITUTION_METHOD_NONE, bad_loc, FALSE, &ns);
    CHECK(hr == E_INVALIDARG && ns == NULL, "H10G-13-P4-LOC: CreateNumberSubstitution(NONE, bad_loc) hr=%#lx", (unsigned long)hr);
    if (ns) IDWriteNumberSubstitution_Release(ns);

    IDWriteFontFace_Release(face);
}

/* =========================================================================
 * 7. H10G-14-P4-WICLOCK: RT::begin_draw wb->AddRef off FLock & FAILED(Lock)
 * ========================================================================= */
typedef struct {
    IWICBitmapVtbl *lpVtbl;
    LONG refs;
    int check_flock;
    int fail_lock_garbage;
    HANDLE ev_in_addref;
    HANDLE ev_other_done;
    int flock_free_ok;
} MockWicBmp;

static HRESULT WINAPI mwb_qi(IWICBitmap *This, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = This;
    InterlockedIncrement(&((MockWicBmp *)This)->refs);
    return S_OK;
}
static ULONG WINAPI mwb_addref(IWICBitmap *This)
{
    MockWicBmp *m = (MockWicBmp *)This;
    LONG r = InterlockedIncrement(&m->refs);
    if (m->check_flock) {
        m->check_flock = 0;
        SetEvent(m->ev_in_addref);
        if (WaitForSingleObject(m->ev_other_done, 500) == WAIT_OBJECT_0)
            m->flock_free_ok = 1;
    }
    return (ULONG)r;
}
static ULONG WINAPI mwb_release(IWICBitmap *This) { return (ULONG)InterlockedDecrement(&((MockWicBmp *)This)->refs); }
static HRESULT WINAPI mwb_getsize(IWICBitmap *This, UINT *w, UINT *h) { (void)This; *w = 16; *h = 16; return S_OK; }
static HRESULT WINAPI mwb_getfmt(IWICBitmap *This, WICPixelFormatGUID *pf) { (void)This; *pf = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT WINAPI mwb_getres(IWICBitmap *This, double *dx, double *dy) { (void)This; *dx = 96.0; *dy = 96.0; return S_OK; }
static HRESULT WINAPI mwb_copypal(IWICBitmap *This, IWICPalette *p) { (void)This; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT WINAPI mwb_copypx(IWICBitmap *This, const WICRect *rc, UINT stride, UINT sz, BYTE *buf)
{ (void)This; (void)rc; (void)stride; if (buf && sz) memset(buf, 0, sz); return S_OK; }
static HRESULT WINAPI mwb_lock(IWICBitmap *This, const WICRect *rc, DWORD flags, IWICBitmapLock **out)
{
    MockWicBmp *m = (MockWicBmp *)This;
    (void)rc; (void)flags;
    if (m->fail_lock_garbage) {
        *out = (IWICBitmapLock *)g_noaccess;
        return E_FAIL;
    }
    *out = NULL;
    return E_FAIL;
}
static HRESULT WINAPI mwb_setpal(IWICBitmap *This, IWICPalette *p) { (void)This; (void)p; return S_OK; }
static HRESULT WINAPI mwb_setres(IWICBitmap *This, double dx, double dy) { (void)This; (void)dx; (void)dy; return S_OK; }

static IWICBitmapVtbl g_mwb_vtbl = {
    mwb_qi, mwb_addref, mwb_release,
    mwb_getsize, mwb_getfmt, mwb_getres, mwb_copypal, mwb_copypx,
    mwb_lock, mwb_setpal, mwb_setres
};

struct flock_worker_ctx {
    ID2D1RenderTarget *rt;
    HANDLE ev_in_addref;
    HANDLE ev_other_done;
};
static DWORD WINAPI flock_worker(void *arg)
{
    struct flock_worker_ctx *c = (struct flock_worker_ctx *)arg;
    if (WaitForSingleObject(c->ev_in_addref, 2000) == WAIT_OBJECT_0) {
        ID2D1RenderTarget_SetDpi(c->rt, 96.f, 96.f); /* acquires FLock */
        SetEvent(c->ev_other_done);
    }
    return 0;
}

static void test_h10g_14_p4_wiclock(void)
{
    ID2D1Factory *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac, "H10G-14-P4-WICLOCK: D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockWicBmp wb;
    memset(&wb, 0, sizeof(wb));
    wb.lpVtbl = &g_mwb_vtbl;
    wb.refs = 1;
    wb.ev_in_addref = CreateEventW(NULL, TRUE, FALSE, NULL);
    wb.ev_other_done = CreateEventW(NULL, TRUE, FALSE, NULL);

    D2D1_RENDER_TARGET_PROPERTIES props;
    memset(&props, 0, sizeof(props));
    props.type = D2D1_RENDER_TARGET_TYPE_SOFTWARE;
    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;

    ID2D1RenderTarget *rt = NULL;
    hr = ID2D1Factory_CreateWicBitmapRenderTarget(fac, (IWICBitmap *)&wb, &props, &rt);
    CHECK(hr == S_OK && rt, "H10G-14-P4-WICLOCK: CreateWicBitmapRenderTarget hr=%#lx", (unsigned long)hr);
    if (rt) {
        /* 7a: wb->AddRef() in RT::begin_draw() must run off FLock + 7b: FAILED(Lock) with garbage *lk must not crash */
        wb.check_flock = 1;
        wb.fail_lock_garbage = 1;
        struct flock_worker_ctx wctx = { rt, wb.ev_in_addref, wb.ev_other_done };
        HANDLE th = CreateThread(NULL, 0, flock_worker, &wctx, 0, NULL);
        CHECK(th != NULL, "H10G-14-P4-WICLOCK: CreateThread");

        ID2D1RenderTarget_BeginDraw(rt);
        hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        if (th) {
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
        }
        CHECK(wb.flock_free_ok == 1, "H10G-14-P4-WICLOCK 7a: wb->AddRef() held FLock (worker SetDpi deadlocked)");
        CHECK(hr == E_FAIL, "H10G-14-P4-WICLOCK 7b: EndDraw hr=%#lx (expected E_FAIL)", (unsigned long)hr);
        ID2D1RenderTarget_Release(rt);
    }
    CloseHandle(wb.ev_in_addref);
    CloseHandle(wb.ev_other_done);
    ID2D1Factory_Release(fac);
}

int main(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (!g_noaccess) return 1;

    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    IDWriteFactory *dw = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dw);
    CHECK(hr == S_OK && dw, "DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (dw) {
        test_h10g_6_sib(dw);
        test_h10g_13_p4_loc(dw);
        IDWriteFactory_Release(dw);
    }

    test_h10u_2_p4();
    test_h10u_3_p4();
    test_h10g_14_p4_wiclock();

    CoUninitialize();
    VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (g_fails) {
        fprintf(stderr, "TEST_H10_P4_POLISH_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H10_P4_POLISH_1440 OK\n");
    return 0;
}
