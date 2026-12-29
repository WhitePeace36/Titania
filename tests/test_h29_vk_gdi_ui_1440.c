/*
 * Focused regression tests for Bug Hunt 29 & 30 Vulkan / GDI+ / ListView / TreeView fixes:
 *   1. H29-WGUI-05 #2: ListView SEH unwind across LVN_ODFINDITEM (W/A), LVN_GETDISPINFO (find_item),
 *      NM_CUSTOMDRAW (subitem post-paint), and LVN_BEGINLABELEDIT (edit_label).
 *   2. H29-WGUI-05 #3: TreeView SEH unwind across TVN_ITEMEXPANDING (TVS_SINGLEEXPAND sibling collapse),
 *      TVN_DELETEITEM (TVE_COLLAPSERESET), TVN_BEGINLABELEDIT (edit_label), and TVN_ENDLABELEDIT (end_edit).
 *   3. H29-WGUI-04: GDI+ GdipFillPolygon / GdipFillPolygon2 / GdipFillPolygonI / GdipFillPolygon2I,
 *      GdipDrawLines / GdipDrawPolygon (solid, dashed, compound, inset) sanity & bad/huge count guards.
 *   4. H29-WGUI-02 & H30-GUM-03: Vulkan vkDestroyDevice / vkDestroySurfaceKHR / swapchain timing & status
 *      SPECIAL_SELF_NS teardown and entry-point sanity.
 */
#define _WIN32_WINNT 0x0A00
#define VK_USE_PLATFORM_WIN32_KHR
#include <windows.h>
#include <commctrl.h>
#include <vulkan/vulkan.h>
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

#define EXC_H29_TEST 0xE0002901u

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
 * 1. ListView & TreeView SEH unwind across synchronous WM_NOTIFY callbacks
 * ============================================================================ */
static UINT g_throw_notify_code = 0;
static int g_throw_on_subitem_postpaint = 0;
static int g_throw_on_tv_collapse = 0;
static int g_notify_hits = 0;

static const WCHAR g_long_label[] =
    L"A_sufficiently_long_label_exceeding_libstdcxx_SSO_capacity_0123456789_ABCDEFGHIJ";

static LRESULT CALLBACK ui_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        const NMHDR *nm = (const NMHDR *)lp;
        if (nm->code == (UINT)NM_CUSTOMDRAW) {
            const NMLVCUSTOMDRAW *cd = (const NMLVCUSTOMDRAW *)lp;
            if (cd->nmcd.dwDrawStage == CDDS_PREPAINT)
                return CDRF_NOTIFYITEMDRAW;
            if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT)
                return CDRF_NOTIFYSUBITEMDRAW | CDRF_NOTIFYPOSTPAINT;
            if (cd->nmcd.dwDrawStage == (CDDS_SUBITEM | CDDS_ITEMPREPAINT))
                return CDRF_NOTIFYPOSTPAINT;
            if (cd->nmcd.dwDrawStage == (CDDS_SUBITEM | CDDS_ITEMPOSTPAINT) && g_throw_on_subitem_postpaint) {
                g_throw_on_subitem_postpaint = 0;
                g_notify_hits++;
                RaiseException(EXC_H29_TEST, 0, 0, NULL);
            }
            return CDRF_DODEFAULT;
        }
        if (nm->code == (UINT)TVN_ITEMEXPANDINGW && g_throw_on_tv_collapse) {
            const NMTREEVIEWW *tv = (const NMTREEVIEWW *)lp;
            if (tv->action == TVE_COLLAPSE) {
                g_throw_on_tv_collapse = 0;
                g_notify_hits++;
                RaiseException(EXC_H29_TEST, 0, 0, NULL);
            }
        }
        if (g_throw_notify_code && nm->code == g_throw_notify_code) {
            g_throw_notify_code = 0;
            g_notify_hits++;
            RaiseException(EXC_H29_TEST, 0, 0, NULL);
        }
        if (nm->code == (UINT)TVN_ENDLABELEDITW) return TRUE;
    }
    return DefWindowProcW(h, m, wp, lp);
}

typedef struct { HWND hwnd; UINT msg; WPARAM wp; LPARAM lp; } SendCtx;
static void send_seh_call(void *arg)
{
    SendCtx *c = (SendCtx *)arg;
    SendMessageW(c->hwnd, c->msg, c->wp, c->lp);
}

static void paint_seh_call(void *arg)
{
    HWND lv = (HWND)arg;
    HDC memdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(memdc, 240, 120);
    HGDIOBJ old = SelectObject(memdc, bmp);
    SendMessageW(lv, WM_PRINTCLIENT, (WPARAM)memdc, PRF_CLIENT);
    SelectObject(memdc, old);
    DeleteObject(bmp);
    DeleteDC(memdc);
}

static void test_listview_seh(HWND parent, HINSTANCE hi)
{
    /* 1a. LVS_OWNERDATA: LVN_ODFINDITEMW & LVN_ODFINDITEMA SEH unwind */
    HWND lv_od = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_OWNERDATA,
                                 0, 0, 240, 120, parent, (HMENU)201, hi, NULL);
    CHECK(lv_od != NULL, "create ownerdata ListView");
    if (lv_od) {
        SendMessageW(lv_od, LVM_SETITEMCOUNT, 10, 0);
        LVFINDINFOW fi;
        memset(&fi, 0, sizeof fi);
        fi.flags = LVFI_STRING;
        fi.psz = g_long_label;

        SendMessageW(lv_od, CCM_SETUNICODEFORMAT, TRUE, 0);
        g_notify_hits = 0;
        g_throw_notify_code = (UINT)LVN_ODFINDITEMW;
        SendCtx sc = { lv_od, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(send_seh_call, &sc, &sn);
        CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
              "ListView LVN_ODFINDITEMW SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);

        SendMessageW(lv_od, CCM_SETUNICODEFORMAT, FALSE, 0);
        g_notify_hits = 0;
        g_throw_notify_code = (UINT)LVN_ODFINDITEMA;
        memset(&sn, 0, sizeof sn);
        caught = seh_call(send_seh_call, &sc, &sn);
        CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
              "ListView LVN_ODFINDITEMA SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);
        DestroyWindow(lv_od);
    }

    /* 1b. Regular ListView: find_item LVN_GETDISPINFO, paint_item NM_CUSTOMDRAW subitem post-paint,
     *     and edit_label LVN_BEGINLABELEDIT SEH unwinds */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_EDITLABELS,
                              0, 0, 240, 120, parent, (HMENU)202, hi, NULL);
    CHECK(lv != NULL, "create ListView");
    if (lv) {
        SendMessageW(lv, CCM_SETUNICODEFORMAT, TRUE, 0);
        LVCOLUMNW col;
        memset(&col, 0, sizeof col);
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.cx = 120;
        col.pszText = (LPWSTR)L"Col0";
        SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
        col.pszText = (LPWSTR)L"Col1";
        SendMessageW(lv, LVM_INSERTCOLUMNW, 1, (LPARAM)&col);

        LVITEMW it;
        memset(&it, 0, sizeof it);
        it.mask = LVIF_TEXT;
        it.iItem = 0;
        it.pszText = LPSTR_TEXTCALLBACKW;
        SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);

        /* find_item -> LVN_GETDISPINFO SEH unwind */
        LVFINDINFOW fi;
        memset(&fi, 0, sizeof fi);
        fi.flags = LVFI_STRING;
        fi.psz = g_long_label;
        g_notify_hits = 0;
        g_throw_notify_code = (UINT)LVN_GETDISPINFOW;
        SendCtx sc = { lv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi };
        struct seh_node sn = { 0, 0 };
        int caught = seh_call(send_seh_call, &sc, &sn);
        CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
              "ListView find_item LVN_GETDISPINFO SEH unwind (caught=%d code=0x%lx)", caught, (unsigned long)sn.code);

        /* Replace item 0 with long literal text for paint & edit tests */
        it.pszText = (LPWSTR)g_long_label;
        SendMessageW(lv, LVM_SETITEMTEXTW, 0, (LPARAM)&it);
        it.iSubItem = 1;
        SendMessageW(lv, LVM_SETITEMTEXTW, 0, (LPARAM)&it);

        /* paint_item -> NM_CUSTOMDRAW subitem post-paint SEH unwind */
        g_notify_hits = 0;
        g_throw_on_subitem_postpaint = 1;
        memset(&sn, 0, sizeof sn);
        caught = seh_call(paint_seh_call, lv, &sn);
        CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
              "ListView paint_item NM_CUSTOMDRAW postpaint SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);

        /* edit_label -> LVN_BEGINLABELEDITW SEH unwind */
        SetFocus(lv);
        g_notify_hits = 0;
        g_throw_notify_code = (UINT)LVN_BEGINLABELEDITW;
        SendCtx ec = { lv, LVM_EDITLABELW, 0, 0 };
        memset(&sn, 0, sizeof sn);
        caught = seh_call(send_seh_call, &ec, &sn);
        CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
              "ListView edit_label LVN_BEGINLABELEDITW SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);

        /* Control still healthy after SEH unwinds */
        CHECK(SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0) == 1, "ListView intact after SEH unwinds");
        DestroyWindow(lv);
    }
}

static void test_treeview_seh(HWND parent, HINSTANCE hi)
{
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"",
                              WS_CHILD | WS_VISIBLE | TVS_HASLINES | TVS_LINESATROOT | TVS_HASBUTTONS | TVS_EDITLABELS | TVS_SINGLEEXPAND,
                              0, 0, 240, 140, parent, (HMENU)203, hi, NULL);
    CHECK(tv != NULL, "create TreeView");
    if (!tv) return;
    SendMessageW(tv, CCM_SETUNICODEFORMAT, TRUE, 0);

    TVINSERTSTRUCTW ins;
    memset(&ins, 0, sizeof ins);
    ins.hParent = TVI_ROOT;
    ins.hInsertAfter = TVI_LAST;
    ins.item.mask = TVIF_TEXT;
    ins.item.pszText = (LPWSTR)g_long_label;
    HTREEITEM hA = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    ins.item.pszText = (LPWSTR)L"SiblingB";
    HTREEITEM hB = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);

    ins.hParent = hA;
    ins.item.pszText = (LPWSTR)L"ChildA1";
    HTREEITEM hA1 = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    ins.item.pszText = (LPWSTR)L"ChildA2";
    HTREEITEM hA2 = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    ins.hParent = hB;
    ins.item.pszText = (LPWSTR)L"ChildB1";
    HTREEITEM hB1 = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    CHECK(hA && hB && hA1 && hA2 && hB1, "TreeView items inserted");

    /* 2a. TVS_SINGLEEXPAND: user expand (VK_ADD) on hB collapses expanded hA via sibs_b -> TVN_ITEMEXPANDING (TVE_COLLAPSE) SEH unwind */
    SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)hB);
    SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)hB);
    SendMessageW(tv, TVM_EXPAND, TVE_EXPAND, (LPARAM)hA);
    g_notify_hits = 0;
    g_throw_on_tv_collapse = 1;
    SendCtx sc = { tv, WM_KEYDOWN, VK_ADD, 0 };
    struct seh_node sn = { 0, 0 };
    int caught = seh_call(send_seh_call, &sc, &sn);
    CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
          "TreeView expand TVS_SINGLEEXPAND sibs_b SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);

    /* 2a2. VK_MULTIPLY (todo_b) SEH unwind across TVN_ITEMEXPANDING */
    SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)hB);
    g_notify_hits = 0;
    g_throw_notify_code = (UINT)TVN_ITEMEXPANDINGW;
    SendCtx mc = { tv, WM_KEYDOWN, VK_MULTIPLY, 0 };
    memset(&sn, 0, sizeof sn);
    caught = seh_call(send_seh_call, &mc, &sn);
    CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
          "TreeView VK_MULTIPLY todo_b SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);

    /* 2b. TVE_COLLAPSE | TVE_COLLAPSERESET: deletes children via kids_b -> TVN_DELETEITEM SEH unwind */
    g_notify_hits = 0;
    g_throw_notify_code = (UINT)TVN_DELETEITEMW;
    SendCtx dc = { tv, TVM_EXPAND, TVE_COLLAPSE | TVE_COLLAPSERESET, (LPARAM)hA };
    memset(&sn, 0, sizeof sn);
    caught = seh_call(send_seh_call, &dc, &sn);
    CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
          "TreeView expand TVE_COLLAPSERESET kids_b SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);

    /* 2c. edit_label -> TVN_BEGINLABELEDITW SEH unwind */
    SetFocus(tv);
    g_notify_hits = 0;
    g_throw_notify_code = (UINT)TVN_BEGINLABELEDITW;
    SendCtx ec = { tv, TVM_EDITLABELW, 0, (LPARAM)hA };
    memset(&sn, 0, sizeof sn);
    caught = seh_call(send_seh_call, &ec, &sn);
    CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
          "TreeView edit_label TVN_BEGINLABELEDITW SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);

    /* 2d. end_edit -> TVN_ENDLABELEDITW SEH unwind */
    SendMessageW(tv, TVM_ENDEDITLABELNOW, TRUE, 0); /* clear any leftover edit */
    HWND ed = (HWND)SendMessageW(tv, TVM_EDITLABELW, 0, (LPARAM)hA);
    CHECK(ed != NULL, "TreeView edit_label started normally");
    if (ed) {
        SetWindowTextW(ed, g_long_label);
        g_notify_hits = 0;
        g_throw_notify_code = (UINT)TVN_ENDLABELEDITW;
        SendCtx endc = { tv, TVM_ENDEDITLABELNOW, FALSE, 0 };
        memset(&sn, 0, sizeof sn);
        caught = seh_call(send_seh_call, &endc, &sn);
        CHECK(caught == 1 && sn.code == EXC_H29_TEST && g_notify_hits == 1,
              "TreeView end_edit TVN_ENDLABELEDITW SEH unwind (caught=%d code=0x%lx hits=%d)", caught, (unsigned long)sn.code, g_notify_hits);
    }

    DestroyWindow(tv);
}

/* ============================================================================
 * 2. GDI+ GdipFillPolygon* / GdipDrawLines / GdipDrawPolygon sanity & guards
 * ============================================================================ */
typedef struct { float X, Y; } GpPtF;
typedef struct { int X, Y; } GpPtI;
typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } GpStartupIn;

static void test_gdiplus_poly_and_lines(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibrary(gdiplus.dll)");
    if (!gp) return;

    typedef int (WINAPI *startup_t)(ULONG_PTR *, const GpStartupIn *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *create_bmp_t)(int, int, int, int, BYTE *, void **);
    typedef int (WINAPI *dispose_img_t)(void *);
    typedef int (WINAPI *from_img_t)(void *, void **);
    typedef int (WINAPI *del_gfx_t)(void *);
    typedef int (WINAPI *create_brush_t)(DWORD, void **);
    typedef int (WINAPI *del_brush_t)(void *);
    typedef int (WINAPI *create_pen_t)(DWORD, float, int, void **);
    typedef int (WINAPI *set_pen_dash_t)(void *, int);
    typedef int (WINAPI *set_pen_align_t)(void *, int);
    typedef int (WINAPI *del_pen_t)(void *);
    typedef int (WINAPI *fill_poly_t)(void *, void *, const GpPtF *, int, int);
    typedef int (WINAPI *fill_poly2_t)(void *, void *, const GpPtF *, int);
    typedef int (WINAPI *fill_polyi_t)(void *, void *, const GpPtI *, int, int);
    typedef int (WINAPI *fill_poly2i_t)(void *, void *, const GpPtI *, int);
    typedef int (WINAPI *draw_lines_t)(void *, void *, const GpPtF *, int);
    typedef int (WINAPI *draw_poly_t)(void *, void *, const GpPtF *, int);

    startup_t pStart = (startup_t)GetProcAddress(gp, "GdiplusStartup");
    shutdown_t pStop = (shutdown_t)GetProcAddress(gp, "GdiplusShutdown");
    create_bmp_t pBmp = (create_bmp_t)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    dispose_img_t pDisp = (dispose_img_t)GetProcAddress(gp, "GdipDisposeImage");
    from_img_t pFromImg = (from_img_t)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    del_gfx_t pDelGfx = (del_gfx_t)GetProcAddress(gp, "GdipDeleteGraphics");
    create_brush_t pBrush = (create_brush_t)GetProcAddress(gp, "GdipCreateSolidFill");
    del_brush_t pDelBrush = (del_brush_t)GetProcAddress(gp, "GdipDeleteBrush");
    create_pen_t pPen = (create_pen_t)GetProcAddress(gp, "GdipCreatePen1");
    set_pen_dash_t pDash = (set_pen_dash_t)GetProcAddress(gp, "GdipSetPenDashStyle");
    set_pen_align_t pAlign = (set_pen_align_t)GetProcAddress(gp, "GdipSetPenMode");
    del_pen_t pDelPen = (del_pen_t)GetProcAddress(gp, "GdipDeletePen");
    fill_poly_t pFillPoly = (fill_poly_t)GetProcAddress(gp, "GdipFillPolygon");
    fill_poly2_t pFillPoly2 = (fill_poly2_t)GetProcAddress(gp, "GdipFillPolygon2");
    fill_polyi_t pFillPolyI = (fill_polyi_t)GetProcAddress(gp, "GdipFillPolygonI");
    fill_poly2i_t pFillPoly2I = (fill_poly2i_t)GetProcAddress(gp, "GdipFillPolygon2I");
    draw_lines_t pDrawLines = (draw_lines_t)GetProcAddress(gp, "GdipDrawLines");
    draw_poly_t pDrawPoly = (draw_poly_t)GetProcAddress(gp, "GdipDrawPolygon");

    CHECK(pStart && pStop && pBmp && pFromImg && pBrush && pPen && pFillPoly && pFillPoly2 && pFillPolyI && pFillPoly2I && pDrawLines && pDrawPoly,
          "gdiplus exports present");
    if (!pStart || !pStop || !pBmp || !pFromImg || !pBrush || !pPen || !pFillPoly || !pDrawLines || !pDrawPoly) return;

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    void *bmp = NULL, *gfx = NULL, *br = NULL, *pen = NULL;
    CHECK(pBmp(64, 64, 0, 0x26200A /* PixelFormat32bppARGB */, NULL, &bmp) == 0 && bmp, "GdipCreateBitmapFromScan0");
    CHECK(pFromImg(bmp, &gfx) == 0 && gfx, "GdipGetImageGraphicsContext");
    CHECK(pBrush(0xFF204080u, &br) == 0 && br, "GdipCreateSolidFill");
    CHECK(pPen(0xFFFF0000u, 2.0f, 2 /* UnitPixel */, &pen) == 0 && pen, "GdipCreatePen1");

    if (gfx && br && pen) {
        GpPtF pts[4] = { {4, 4}, {60, 4}, {60, 60}, {4, 60} };
        GpPtI ptsi[4] = { {8, 8}, {56, 8}, {56, 56}, {8, 56} };
        CHECK(pFillPoly(gfx, br, pts, 4, 0) == 0, "GdipFillPolygon alternate");
        CHECK(pFillPoly(gfx, br, pts, 4, 1) == 0, "GdipFillPolygon winding");
        CHECK(pFillPoly2(gfx, br, pts, 4) == 0, "GdipFillPolygon2");
        CHECK(pFillPolyI(gfx, br, ptsi, 4, 0) == 0, "GdipFillPolygonI");
        CHECK(pFillPoly2I(gfx, br, ptsi, 4) == 0, "GdipFillPolygon2I");
        CHECK(pDrawLines(gfx, pen, pts, 4) == 0, "GdipDrawLines solid");
        CHECK(pDrawPoly(gfx, pen, pts, 4) == 0, "GdipDrawPolygon solid");

        /* Dashed open polyline exercises clean_poly in stroke_quads */
        if (pDash) {
            pDash(pen, 1 /* DashStyleDash */);
            CHECK(pDrawLines(gfx, pen, pts, 4) == 0, "GdipDrawLines dashed");
            pDash(pen, 0 /* DashStyleSolid */);
        }
        /* Inset alignment exercises offset_poly in stroke_device */
        if (pAlign) {
            pAlign(pen, 1 /* PenAlignmentInset */);
            CHECK(pDrawPoly(gfx, pen, pts, 4) == 0, "GdipDrawPolygon inset");
        }
        /* Huge/unmapped count rejected cleanly without abort */
        CHECK(pFillPoly(gfx, br, pts, 0x3FFFFFFF, 0) != 0, "GdipFillPolygon huge count rejected cleanly");
        CHECK(pFillPolyI(gfx, br, ptsi, 0x3FFFFFFF, 0) != 0, "GdipFillPolygonI huge count rejected cleanly");
        CHECK(pDrawLines(gfx, pen, pts, 0x3FFFFFFF) != 0, "GdipDrawLines huge count rejected cleanly");
    }

    if (pen) pDelPen(pen);
    if (br) pDelBrush(br);
    if (gfx) pDelGfx(gfx);
    if (bmp) pDisp(bmp);
    pStop(tok);
}

/* ============================================================================
 * 3. Vulkan device/surface teardown & SPECIAL_SELF_NS proc sanity
 * ============================================================================ */
static void test_vulkan_teardown(void)
{
    HMODULE vkm = LoadLibraryA("vulkan-1.dll");
    CHECK(vkm != NULL, "LoadLibrary(vulkan-1.dll)");
    if (!vkm) return;

    PFN_vkGetInstanceProcAddr gipa = (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(vkm, "vkGetInstanceProcAddr");
    PFN_vkGetDeviceProcAddr gdpa = (PFN_vkGetDeviceProcAddr)(void *)GetProcAddress(vkm, "vkGetDeviceProcAddr");
    CHECK(gipa != NULL && gdpa != NULL, "vkGetInstanceProcAddr & vkGetDeviceProcAddr present");
    if (!gipa || !gdpa) return;

    PFN_vkCreateInstance pCreateInst = (PFN_vkCreateInstance)gipa(VK_NULL_HANDLE, "vkCreateInstance");
    CHECK(pCreateInst != NULL, "vkCreateInstance present");
    if (!pCreateInst) return;

    static const char *const exts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkApplicationInfo ai;
    memset(&ai, 0, sizeof ai);
    ai.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    ai.apiVersion = VK_MAKE_VERSION(1, 1, 0);
    VkInstanceCreateInfo ici;
    memset(&ici, 0, sizeof ici);
    ici.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    ici.pApplicationInfo = &ai;
    ici.enabledExtensionCount = 2;
    ici.ppEnabledExtensionNames = exts;

    VkInstance inst = VK_NULL_HANDLE;
    VkResult vr = pCreateInst(&ici, NULL, &inst);
    if (vr != VK_SUCCESS || !inst) {
        /* Try without WSI extensions if no WSI in sandbox */
        ici.enabledExtensionCount = 0;
        ici.ppEnabledExtensionNames = NULL;
        vr = pCreateInst(&ici, NULL, &inst);
        if (vr != VK_SUCCESS || !inst) {
            printf("[skip] Vulkan ICD unavailable (vr=%d)\n", (int)vr);
            return;
        }
    }

    PFN_vkDestroyInstance pDestroyInst = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    PFN_vkEnumeratePhysicalDevices pEnumPD = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    PFN_vkCreateDevice pCreateDev = (PFN_vkCreateDevice)gipa(inst, "vkCreateDevice");
    PFN_vkDestroyDevice pDestroyDev = (PFN_vkDestroyDevice)gipa(inst, "vkDestroyDevice");
    PFN_vkCreateWin32SurfaceKHR pCreateWin32 = (PFN_vkCreateWin32SurfaceKHR)gipa(inst, "vkCreateWin32SurfaceKHR");
    PFN_vkDestroySurfaceKHR pDestroySurf = (PFN_vkDestroySurfaceKHR)gipa(inst, "vkDestroySurfaceKHR");
    CHECK(pDestroyInst && pEnumPD && pCreateDev && pDestroyDev, "core Vulkan instance procs");

    /* Surface create & vkDestroySurfaceKHR (SPECIAL_SELF_NS) */
    if (pCreateWin32 && pDestroySurf && ici.enabledExtensionCount == 2) {
        VkWin32SurfaceCreateInfoKHR sci;
        memset(&sci, 0, sizeof sci);
        sci.sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR;
        sci.hwnd = NULL;
        VkSurfaceKHR surf = VK_NULL_HANDLE;
        vr = pCreateWin32(inst, &sci, NULL, &surf);
        CHECK(vr == VK_SUCCESS && surf != VK_NULL_HANDLE, "vkCreateWin32SurfaceKHR(hwnd=NULL) vr=%d", (int)vr);
        if (vr == VK_SUCCESS && surf) pDestroySurf(inst, surf, NULL);
        pDestroySurf(inst, VK_NULL_HANDLE, NULL);
    }

    /* Device create & vkDestroyDevice (SPECIAL_SELF_NS) + null-device teardown */
    uint32_t npd = 0;
    if (pEnumPD && pEnumPD(inst, &npd, NULL) == VK_SUCCESS && npd > 0) {
        VkPhysicalDevice pd = VK_NULL_HANDLE;
        npd = 1;
        if (pEnumPD(inst, &npd, &pd) == VK_SUCCESS && pd) {
            float prio = 1.0f;
            VkDeviceQueueCreateInfo qci;
            memset(&qci, 0, sizeof qci);
            qci.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
            qci.queueFamilyIndex = 0;
            qci.queueCount = 1;
            qci.pQueuePriorities = &prio;
            VkDeviceCreateInfo dci;
            memset(&dci, 0, sizeof dci);
            dci.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
            dci.queueCreateInfoCount = 1;
            dci.pQueueCreateInfos = &qci;
            VkDevice dev = VK_NULL_HANDLE;
            vr = pCreateDev(pd, &dci, NULL, &dev);
            CHECK(vr == VK_SUCCESS && dev != VK_NULL_HANDLE, "vkCreateDevice vr=%d", (int)vr);
            if (vr == VK_SUCCESS && dev) {
                PFN_vkDestroyDevice pDevDestroy = (PFN_vkDestroyDevice)gdpa(dev, "vkDestroyDevice");
                CHECK(pDevDestroy != NULL, "gdpa(vkDestroyDevice)");
                (pDevDestroy ? pDevDestroy : pDestroyDev)(dev, NULL);
            }
        }
    }
    if (pDestroyDev) pDestroyDev(VK_NULL_HANDLE, NULL);
    if (pDestroyInst) pDestroyInst(inst, NULL);
}

int main(void)
{
    InitCommonControls();
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = ui_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H29ParentCls";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H29ParentCls", L"H29", WS_OVERLAPPEDWINDOW, 0, 0, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "create parent window");
    if (parent) {
        test_listview_seh(parent, wc.hInstance);
        test_treeview_seh(parent, wc.hInstance);
        DestroyWindow(parent);
    }

    test_gdiplus_poly_and_lines();
    test_vulkan_teardown();

    if (g_fails == 0) {
        printf("TEST_H29_VK_GDI_UI_1440 OK\n");
        return 0;
    }
    printf("TEST_H29_VK_GDI_UI_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
