/*
 * comctl32: property sheets and wizards (PropertySheetA/W, CreatePropertySheetPageA/W,
 * DestroyPropertySheetPage).
 *
 *  - Pages from PROPSHEETPAGE arrays (PSH_PROPSHEETPAGE) or HPROPSHEETPAGEs; the page structure is
 *    copied with everything the application put after it (WM_INITDIALOG gets the copy), page
 *    callbacks (PSPCB_ADDREF / CREATE / RELEASE), pcRefParent, titles from PSP_USETITLE or the template.
 *  - The sheet is a dialog built in memory: a tab control (one tab per page) with OK / Cancel /
 *    Apply (/ Help) under it, or for wizards Back / Next / Finish / Cancel (/ Help) under an etched
 *    line, Wizard97 headers with title and subtitle; its size fits the largest page. Page dialogs are
 *    created when first shown (PSP_PREMATURE: at once) as DS_CONTROL children.
 *  - Notifications to the pages: PSN_SETACTIVE (refuse with -1, or jump to a page id in wizards),
 *    PSN_KILLACTIVE, PSN_APPLY (PSNRET_INVALID / INVALID_NOCHANGEPAGE), PSN_RESET, PSN_QUERYCANCEL,
 *    PSN_WIZBACK / WIZNEXT / WIZFINISH, PSN_HELP. Sheet callbacks: PSCB_PRECREATE, PSCB_INITIALIZED,
 *    PSCB_BUTTONPRESSED.
 *  - PSM_*: SETCURSEL / SETCURSELID, ADDPAGE / INSERTPAGE / REMOVEPAGE, CHANGED / UNCHANGED (Apply),
 *    APPLY, PRESSBUTTON, SETWIZBUTTONS / SHOWWIZBUTTONS / ENABLEWIZBUTTONS, SETTITLE, SETFINISHTEXT,
 *    SETNEXTTEXT, SETBUTTONTEXT, SETHEADERTITLE / SUBTITLE, CANCELTOCLOSE, QUERYSIBLINGS,
 *    RESTARTWINDOWS / REBOOTSYSTEM, GETTABCONTROL, GETCURRENTPAGEHWND (NULL once a modeless sheet is
 *    done), ISDIALOGMESSAGE, the index/page/hwnd/id conversions, GETRESULT, RECALCPAGESIZES.
 *  - Modal sheets run their own loop with the owner disabled and return 1 (IDOK), the
 *    ID_PSRESTARTWINDOWS / ID_PSREBOOTSYSTEM result, 0 when cancelled or -1 on failure; PSH_MODELESS
 *    returns the window.
 */
#include "ui.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/plain_lock.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <memory>
#include <new>
#include <utility>
#include <unordered_map>
#include <unordered_set>
#include <vector>

using namespace tt_ui;

namespace {

enum { PSP_DLGINDIRECT = 1, PSP_USEHICON = 2, PSP_USEICONID = 4, PSP_USETITLE = 8, PSP_RTLREADING = 0x10, PSP_HASHELP = 0x20, PSP_USEREFPARENT = 0x40,
       PSP_USECALLBACK = 0x80, PSP_PREMATURE = 0x400, PSP_HIDEHEADER = 0x800, PSP_USEHEADERTITLE = 0x1000, PSP_USEHEADERSUBTITLE = 0x2000 };
enum : DWORD { PSH_PROPTITLE = 1, PSH_USEHICON = 2, PSH_USEICONID = 4, PSH_PROPSHEETPAGE = 8, PSH_WIZARDHASFINISH = 0x10, PSH_WIZARD = 0x20,
       PSH_USEPSTARTPAGE = 0x40, PSH_NOAPPLYNOW = 0x80, PSH_USECALLBACK = 0x100, PSH_HASHELP = 0x200, PSH_MODELESS = 0x400, PSH_RTLREADING = 0x800,
       PSH_WIZARDCONTEXTHELP = 0x1000, PSH_WIZARD97_OLD = 0x2000, PSH_AEROWIZARD = 0x4000, PSH_WATERMARK = 0x8000, PSH_USEHBMWATERMARK = 0x10000,
       PSH_USEHPLWATERMARK = 0x20000, PSH_STRETCHWATERMARK = 0x40000, PSH_HEADER = 0x80000, PSH_USEHBMHEADER = 0x100000, PSH_USEPAGELANG = 0x200000,
       PSH_WIZARD_LITE = 0x400000, PSH_WIZARD97 = 0x1000000, PSH_NOCONTEXTHELP = 0x2000000 };
enum { PSPCB_ADDREF = 0, PSPCB_RELEASE = 1, PSPCB_CREATE = 2 };
enum { PSCB_INITIALIZED = 1, PSCB_PRECREATE = 2, PSCB_BUTTONPRESSED = 3 };
enum { PSN_SETACTIVE = -200, PSN_KILLACTIVE = -201, PSN_APPLY = -202, PSN_RESET = -203, PSN_HELP = -205, PSN_WIZBACK = -206, PSN_WIZNEXT = -207,
       PSN_WIZFINISH = -208, PSN_QUERYCANCEL = -209, PSN_QUERYINITIALFOCUS = -213 };
enum { PSNRET_NOERROR = 0, PSNRET_INVALID = 1, PSNRET_INVALID_NOCHANGEPAGE = 2 };
enum { PSWIZB_BACK = 1, PSWIZB_NEXT = 2, PSWIZB_FINISH = 4, PSWIZB_DISABLEDFINISH = 8, PSWIZB_CANCEL = 0x10 };
enum { PSBTN_BACK, PSBTN_NEXT, PSBTN_FINISH, PSBTN_OK, PSBTN_APPLYNOW, PSBTN_CANCEL, PSBTN_HELP };
enum { IDC_TABCONTROL = 0x3020, IDC_APPLY_BUTTON = 0x3021, IDC_BACK_BUTTON = 0x3023, IDC_NEXT_BUTTON = 0x3024, IDC_FINISH_BUTTON = 0x3025,
       IDC_SUNKEN_LINE = 0x3026, IDHELP_ = 9, IDOK_ = 1, IDCANCEL_ = 2 };
enum { ID_PSRESTARTWINDOWS = 2, ID_PSREBOOTSYSTEM = 3 };
constexpr uint32_t PAGE_MAGIC = 0x50534850;   /* "PHSP" */
constexpr UINT MAX_PROP_PAGES = 100;   /* MAXPROPPAGES on Windows */
constexpr int TCN_SELCHANGE_ = -551, TCN_SELCHANGING_ = -552;
constexpr int DWLP_MSGRESULT = 0;

/* PROPSHEETPAGEA/W share the layout; strings are char or WCHAR */
struct PROPSHEETPAGE_ {
    DWORD dwSize, dwFlags; HINSTANCE hInstance; const void *pszTemplate; HANDLE hIcon; const void *pszTitle;
    void *pfnDlgProc; LPARAM lParam; void *pfnCallback; UINT *pcRefParent; const void *pszHeaderTitle, *pszHeaderSubTitle; HANDLE hActCtx;
};
struct PROPSHEETHEADER_ {
    DWORD dwSize, dwFlags; HWND hwndParent; HINSTANCE hInstance; HANDLE hIcon; const void *pszCaption; UINT nPages; const void *nStartPage;
    const void *ppsp; void *pfnCallback; HANDLE hbmWatermark; HANDLE hplWatermark; HANDLE hbmHeader;
};
typedef UINT (WINAPI *page_cb_t)(HWND, UINT, void *);
typedef int (WINAPI *sheet_cb_t)(HWND, UINT, LPARAM);
typedef INT_PTR (WINAPI *DLGPROC_)(HWND, UINT, WPARAM, LPARAM);

UINT call_page_cb(void *fn, HWND h, UINT msg, PROPSHEETPAGE_ *p)
{
    if (!tt_code_callable(fn)) return 0;
    tt::AppCall app;
    return ((page_cb_t)fn)(h, msg, p);
}
int call_sheet_cb(void *fn, HWND h, UINT msg, LPARAM lp)
{
    if (!tt_code_callable(fn)) return 0;
    tt::AppCall app;
    return ((sheet_cb_t)fn)(h, msg, lp);
}
struct PSHNOTIFY_ { NMHDR_ hdr; LPARAM lParam; };
struct TCITEM_ { UINT mask; DWORD dwState, dwStateMask; void *pszText; int cchTextMax, iImage; LPARAM lParam; };

struct page {
    uint32_t magic = PAGE_MAGIC;
    BYTE *psp_buf = nullptr;   /* the application's PROPSHEETPAGE, everything dwSize covers (guest heap < 2 GiB) */
    size_t psp_sz = 0;
    bool ansi = false;
    char *title_a = nullptr;
    std::u16string title, header_title, header_sub;
    PROPSHEETPAGE_ *p() { return (PROPSHEETPAGE_ *)psp_buf; }
    ~page() { tt::kill_magic(magic); if (title_a) tt_heap_free(title_a); if (psp_buf) tt_heap_free(psp_buf); }
};
pthread_mutex_t g_pages_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<void *, std::shared_ptr<page>> g_pages;

std::shared_ptr<page> page_of(void *h)
{
    if (!h) return nullptr;
    tt::SysvScopedLock l(g_pages_lock);
    auto it = g_pages.find(h);
    if (it == g_pages.end() || !it->second || it->second->magic != PAGE_MAGIC) return nullptr;
    return it->second;
}

std::u16string res_string(HINSTANCE inst, const void *s, bool ansi)
{
    if (!s) return u"";
    if ((ULONG_PTR)s < 0x10000) {
        UI("user32", LoadStringW, int (WINAPI *)(HINSTANCE, UINT, WCHAR *, int));
        WCHAR buf[512]; int n = LoadStringW_(inst, (UINT)(ULONG_PTR)s, buf, 512);
        return n > 0 ? std::u16string((const char16_t *)buf, (size_t)n) : u"";
    }
    return text_in(s, ansi);
}

/* bounded, fault-safe sizing of an in-memory dialog template (DLGTEMPLATE or DLGTEMPLATEEX) */
constexpr size_t MAX_TEMPLATE_BYTES_ = SIZE_MAX;
bool skip_sz(const BYTE *t, size_t off, size_t limit, size_t *out_off)
{
    if (off > limit || limit - off < 2 || !tt_mem_readable(t + off, 2)) return false;
    WORD w = 0;
    memcpy(&w, t + off, 2);
    if (w == 0xFFFF) {
        if (limit - off < 4 || !tt_mem_readable(t + off, 4)) return false;
        *out_off = off + 4;
        return true;
    }
    while (w != 0) {
        off += 2;
        if (off > limit || limit - off < 2 || !tt_mem_readable(t + off, 2)) return false;
        memcpy(&w, t + off, 2);
    }
    *out_off = off + 2;
    return true;
}
size_t template_size(const BYTE *t, size_t limit = MAX_TEMPLATE_BYTES_)
{
    if (!t || limit < 18 || !tt_mem_readable(t, 4)) return 0;
    WORD w0 = 0, w1 = 0;
    memcpy(&w0, t, 2); memcpy(&w1, t + 2, 2);
    bool ex = (w0 == 1 && w1 == 0xFFFF);
    size_t hdr_sz = ex ? 26u : 18u;
    if (limit < hdr_sz || !tt_mem_readable(t, hdr_sz)) return 0;
    DWORD style = 0;
    WORD n = 0;
    memcpy(&style, t + (ex ? 12 : 0), sizeof style);
    memcpy(&n, t + (ex ? 16 : 8), sizeof n);
    size_t off = hdr_sz;
    if (!skip_sz(t, off, limit, &off) || !skip_sz(t, off, limit, &off) || !skip_sz(t, off, limit, &off)) return 0;
    if (style & 0x48 /* DS_SETFONT | DS_SHELLFONT */) {
        size_t fsz = ex ? 6u : 2u;
        if (off > limit || limit - off < fsz || !tt_mem_readable(t + off, fsz)) return 0;
        off += fsz;
        if (!skip_sz(t, off, limit, &off)) return 0;
    }
    size_t item_hdr = ex ? 24u : 18u;
    for (int i = 0; i < (int)n; i++) {
        size_t aligned = (size_t)((((ULONG_PTR)(t + off) + 3u) & ~(ULONG_PTR)3u) - (ULONG_PTR)t);
        if (aligned < off || aligned > limit || limit - aligned < item_hdr || !tt_mem_readable(t + aligned, item_hdr)) return 0;
        off = aligned + item_hdr;
        if (!skip_sz(t, off, limit, &off) || !skip_sz(t, off, limit, &off)) return 0;
        if (off > limit || limit - off < 2 || !tt_mem_readable(t + off, 2)) return 0;
        WORD extra = 0;
        memcpy(&extra, t + off, 2);
        off += 2;
        if (off > limit || limit - off < extra || (extra && !tt_mem_readable(t + off, extra))) return 0;
        off += extra;
    }
    return off;
}
void template_dims(const BYTE *t, int *cx, int *cy, size_t limit = MAX_TEMPLATE_BYTES_)
{
    *cx = 0; *cy = 0;
    if (!t || limit < 18 || !tt_mem_readable(t, 4)) return;
    WORD w0 = 0, w1 = 0;
    memcpy(&w0, t, 2); memcpy(&w1, t + 2, 2);
    bool ex = (w0 == 1 && w1 == 0xFFFF);
    size_t hdr_sz = ex ? 26u : 18u;
    if (limit < hdr_sz || !tt_mem_readable(t, hdr_sz)) return;
    short dim[2] = {};
    memcpy(dim, t + (ex ? 22 : 14), sizeof dim);
    *cx = dim[0]; *cy = dim[1];
}
std::u16string template_caption(const BYTE *t, size_t limit = MAX_TEMPLATE_BYTES_)
{
    if (!t || limit < 18 || !tt_mem_readable(t, 4)) return u"";
    WORD w0 = 0, w1 = 0;
    memcpy(&w0, t, 2); memcpy(&w1, t + 2, 2);
    bool ex = (w0 == 1 && w1 == 0xFFFF);
    size_t off = ex ? 26u : 18u;
    if (limit < off || !tt_mem_readable(t, off)) return u"";
    if (!skip_sz(t, off, limit, &off) || !skip_sz(t, off, limit, &off)) return u"";
    std::u16string out;
    while (off <= limit && limit - off >= 2 && tt_mem_readable(t + off, 2)) {
        WORD ch = 0;
        memcpy(&ch, t + off, 2);
        if (!ch) break;
        out.push_back((char16_t)ch);
        off += 2;
    }
    return out;
}
struct page_font {
    bool has_font = false;
    WORD point = 0, weight = 0;
    BYTE italic = 0, charset = 0;
    std::u16string face;
};
bool template_font(const BYTE *t, size_t limit, page_font *out)
{
    *out = {};
    if (!t || !limit) return false;
    limit = std::min(limit, (size_t)(~(uintptr_t)0 - (uintptr_t)t));
    if (limit < 18 || !tt_mem_readable(t, 4)) return false;
    WORD w0 = 0, w1 = 0;
    memcpy(&w0, t, 2); memcpy(&w1, t + 2, 2);
    bool ex = (w0 == 1 && w1 == 0xFFFF);
    size_t off = ex ? 26u : 18u;
    if (limit < off || !tt_mem_readable(t, off)) return false;
    DWORD style = 0;
    memcpy(&style, t + (ex ? 12 : 0), sizeof style);
    if (!(style & 0x40 /* DS_SETFONT */)) return false;
    if (!skip_sz(t, off, limit, &off) || !skip_sz(t, off, limit, &off) || !skip_sz(t, off, limit, &off)) return false;
    if (off > limit || limit - off < 2 || !tt_mem_readable(t + off, 2)) return false;
    memcpy(&out->point, t + off, 2); off += 2;
    if (ex) {
        if (off > limit || limit - off < 4 || !tt_mem_readable(t + off, 4)) return false;
        memcpy(&out->weight, t + off, 2);
        WORD ic = 0; memcpy(&ic, t + off + 2, 2);
        out->italic = (BYTE)(ic & 0xFF); out->charset = (BYTE)(ic >> 8);
        off += 4;
    }
    bool nul = false;
    while (off <= limit && limit - off >= 2 && tt_mem_readable(t + off, 2)) {
        WORD ch = 0; memcpy(&ch, t + off, 2);
        if (!ch) { nul = true; break; }
        out->face.push_back((char16_t)ch);
        off += 2;
    }
    out->has_font = nul && (!out->face.empty() || out->point == 0x7FFF);
    return out->has_font;
}
void template_base_units(const BYTE *t, size_t limit, int *xbase, int *ybase)
{
    UI("user32", GetDialogBaseUnits, LONG (WINAPI *)(void));
    LONG u = GetDialogBaseUnits_ ? GetDialogBaseUnits_() : 0x00100008;
    *xbase = UI_LOWORD(u); *ybase = UI_HIWORD(u);
    page_font pf;
    if (!template_font(t, limit, &pf)) return;
    HANDLE font = nullptr;
    bool own = false;
    if (pf.point == 0x7FFF) {
        font = default_font();
    } else {
        UI("gdi32", CreateFontIndirectW, HANDLE (WINAPI *)(const void *));
        struct { LONG h, w, esc, orient, weight; BYTE italic, underline, strike, charset, outprec, clipprec, quality, pitch; WCHAR face[32]; } lf = {};
        lf.h = -(LONG)((pf.point * 96 + 36) / 72);
        lf.weight = pf.weight ? pf.weight : 400;
        lf.italic = pf.italic;
        lf.charset = pf.charset ? pf.charset : 1;
        size_t n = std::min<size_t>(pf.face.size(), 31);
        for (size_t i = 0; i < n; i++) lf.face[i] = (WCHAR)pf.face[i];
        font = CreateFontIndirectW_ ? CreateFontIndirectW_(&lf) : nullptr;
        if (font) own = true;
        else font = default_font();
    }
    if (!font) return;
    window_dc d(nullptr, false);
    if (d.dc) {
        gdi g(d.dc);
        HANDLE old = g.select(font);
        static const char16_t alpha[] = u"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        SIZE sz = g.extent(alpha, 52);
        if (sz.cx > 0) *xbase = (sz.cx / 26 + 1) / 2;
        *ybase = g.line_height();
        g.select(old);
    }
    if (own) { UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE)); DeleteObject_(font); }
}
HANDLE load_sheet_bmp(HINSTANCE inst, const void *res, bool ansi)
{
    if (!res) return nullptr;
    if (ansi && (ULONG_PTR)res >= 0x10000) {
        UI("user32", LoadBitmapA, HANDLE (WINAPI *)(HINSTANCE, const char *));
        return LoadBitmapA_ ? LoadBitmapA_(inst, (const char *)res) : nullptr;
    }
    UI("user32", LoadBitmapW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *));
    return LoadBitmapW_ ? LoadBitmapW_(inst, (const WCHAR *)res) : nullptr;
}
/* the page's template */
const BYTE *page_template(page *pg, size_t *limit_out = nullptr)
{
    PROPSHEETPAGE_ *p = pg->p();
    if (limit_out) *limit_out = MAX_TEMPLATE_BYTES_;
    if (p->dwFlags & PSP_DLGINDIRECT) return (const BYTE *)p->pszTemplate;
    UI("kernel32", FindResourceW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *, const WCHAR *));
    UI("kernel32", FindResourceA, HANDLE (WINAPI *)(HINSTANCE, const char *, const char *));
    UI("kernel32", LoadResource, HANDLE (WINAPI *)(HINSTANCE, HANDLE));
    UI("kernel32", LockResource, void *(WINAPI *)(HANDLE));
    UI("kernel32", SizeofResource, DWORD (WINAPI *)(HINSTANCE, HANDLE));
    HANDLE r = pg->ansi && (ULONG_PTR)p->pszTemplate >= 0x10000 ? FindResourceA_(p->hInstance, (const char *)p->pszTemplate, (const char *)(ULONG_PTR)5)
                                                               : FindResourceW_(p->hInstance, (const WCHAR *)p->pszTemplate, (const WCHAR *)(ULONG_PTR)5 /* RT_DIALOG */);
    if (!r) return nullptr;
    if (limit_out && SizeofResource_) {
        DWORD rsz = SizeofResource_(p->hInstance, r);
        if (rsz) *limit_out = std::min<size_t>(rsz, MAX_TEMPLATE_BYTES_);
    }
    HANDLE g = LoadResource_(p->hInstance, r);
    return g ? (const BYTE *)LockResource_(g) : nullptr;
}

static void psp_ref_adjust(UINT *ref, int delta)
{
    if (!ref) return;
    UINT v = 0;
    if (tt_peek_copy(&v, ref, sizeof v)) {
        v += (UINT)delta;
        (void)tt_poke_copy(ref, &v, sizeof v);
    }
}

static constexpr size_t PSP_V1_SIZE_ = offsetof(PROPSHEETPAGE_, pszHeaderTitle);
std::shared_ptr<page> create_page(const PROPSHEETPAGE_ *src, bool ansi)
{
    DWORD sz = 0;
    if (!src || !tt_peek_copy(&sz, src, sizeof sz)) return nullptr;
    if (sz < PSP_V1_SIZE_ || !tt_mem_readable(src, sz)) return nullptr;
    tt::Box<std::shared_ptr<page>> pg_b;
    if (pg_b.p) *pg_b.p = tt::try_make_shared<page>();
    if (!pg_b.p || !*pg_b.p) return nullptr;
    page *pg = pg_b.p->get();
    size_t alloc_sz = std::max<size_t>(sz, sizeof(PROPSHEETPAGE_));
    pg->psp_buf = static_cast<BYTE *>(tt_heap_alloc(alloc_sz, true));
    if (!pg->psp_buf) return nullptr;
    pg->psp_sz = alloc_sz;
    pg->ansi = ansi;
    if (!tt_peek_copy(pg->psp_buf, src, sz)) return nullptr;
    PROPSHEETPAGE_ *p = pg->p();
    p->dwSize = sz;   /* pinned snapshot size */
    if (p->dwFlags & PSP_USETITLE) {
        pg->title = res_string(p->hInstance, p->pszTitle, ansi);
        if (ansi && (ULONG_PTR)p->pszTitle >= 0x10000) {
            std::string tmp_a;
            if (tt_peek_guest_astr((const char *)p->pszTitle, tmp_a)) {
                pg->title_a = static_cast<char *>(tt_heap_alloc(tmp_a.size() + 1u, true));
                if (!pg->title_a) return nullptr;
                if (!tmp_a.empty()) memcpy(pg->title_a, tmp_a.data(), tmp_a.size());
                p->pszTitle = pg->title_a;
            }
        }
    }
    if (sz >= offsetof(PROPSHEETPAGE_, pszHeaderSubTitle)) {
        if (p->dwFlags & PSP_USEHEADERTITLE) pg->header_title = res_string(p->hInstance, p->pszHeaderTitle, ansi);
        if (p->dwFlags & PSP_USEHEADERSUBTITLE && sz >= offsetof(PROPSHEETPAGE_, hActCtx)) pg->header_sub = res_string(p->hInstance, p->pszHeaderSubTitle, ansi);
    }
    if ((p->dwFlags & PSP_USECALLBACK) && p->pfnCallback && !tt_code_callable(p->pfnCallback)) return nullptr;
    UINT *ref_parent = ((p->dwFlags & PSP_USEREFPARENT) && sz >= offsetof(PROPSHEETPAGE_, pcRefParent) + sizeof(p->pcRefParent)) ? p->pcRefParent : nullptr;
    psp_ref_adjust(ref_parent, +1);
    if ((p->dwFlags & PSP_USECALLBACK) && sz > PSP_V1_SIZE_ && p->pfnCallback) call_page_cb(p->pfnCallback, nullptr, PSPCB_ADDREF, p);
    bool tracked = false;
    {
        tt::SysvScopedLock l(g_pages_lock);
        if (tt::try_hash_insert_probe(g_pages)) {
            g_pages.emplace(pg, *pg_b.p);
            tracked = true;
        }
    }
    if (!tracked) {
        if ((p->dwFlags & PSP_USECALLBACK) && sz > PSP_V1_SIZE_ && p->pfnCallback) call_page_cb(p->pfnCallback, nullptr, PSPCB_RELEASE, p);
        psp_ref_adjust(ref_parent, -1);
        return nullptr;
    }
    return std::move(*pg_b.p);
}
bool destroy_page(page *pg);
/* Accept either an HPROPSHEETPAGE or a raw PROPSHEETPAGE[AW]* (Windows legacy compat) */
std::shared_ptr<page> resolve_page_handle(void *h, bool sheet_ansi)
{
    if (auto pg = page_of(h)) return pg;
    DWORD sz = 0;
    if (!h || !tt_peek_copy(&sz, h, sizeof sz)) return nullptr;
    if (sz < PSP_V1_SIZE_ || !tt_mem_readable(h, sz)) return nullptr;
    auto pg = create_page((const PROPSHEETPAGE_ *)h, sheet_ansi);
    if (!pg) return nullptr;
    if (!page_template(pg.get())) { page *raw = pg.get(); pg.reset(); destroy_page(raw); return nullptr; }
    return pg;
}
bool destroy_page(page *pg)
{
    if (!pg) return false;
    tt::Box<std::shared_ptr<page>> held_b;
    if (!held_b.p) return false;
    {
        tt::SysvScopedLock l(g_pages_lock);
        auto it = g_pages.find(pg);
        if (it == g_pages.end() || !it->second || it->second->magic != PAGE_MAGIC) return false;
        *held_b.p = std::move(it->second);
        g_pages.erase(it);
    }
    PROPSHEETPAGE_ *p = (*held_b.p)->p();
    UINT *ref_parent = ((p->dwFlags & PSP_USEREFPARENT) && p->dwSize > offsetof(PROPSHEETPAGE_, pcRefParent)) ? p->pcRefParent : nullptr;
    if ((p->dwFlags & PSP_USECALLBACK) && p->pfnCallback) call_page_cb(p->pfnCallback, nullptr, PSPCB_RELEASE, p);
    psp_ref_adjust(ref_parent, -1);
    return true;
}

struct sheet_page { std::shared_ptr<page> pg; HWND hwnd = nullptr; bool own = true; };
struct sheet {
    HWND hwnd = nullptr, parent = nullptr, tab = nullptr;
    PROPSHEETHEADER_ h = {};
    DWORD flags = 0;
    bool ansi = false, wizard = false, wizard97 = false, modeless = false, ended = false, active_valid = true, changed = false, initializing = true, shown = false;
    bool dead = false;   /* WM_NCDESTROY ran; a modeless sheet is freed once busy drops to 0 */
    int busy = 0;        /* sheet_proc frames (and property_sheet's creation) using this sheet */
    std::vector<sheet_page> pages;
    int active = -1, start = 0;
    INT_PTR result = 0;
    std::u16string caption, finish_text;
    RECT page_rect = {};   /* where pages go, sheet client coordinates */
    int header_h = 0;
    HANDLE header_font = nullptr, watermark = nullptr, header_bmp = nullptr, icon = nullptr;
    std::vector<HWND> changed_pages;
    std::vector<page *> creating;   /* pages inside create_page_window: their own WM_INITDIALOG may ask for them again */
    sheet *next_retired = nullptr;
};
pthread_mutex_t g_pending_sheets_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<sheet *> g_pending_sheets;
pthread_mutex_t g_sheet_busy_lock = PTHREAD_MUTEX_INITIALIZER;
sheet *g_retired_sheets = nullptr;
sheet *g_retired_full_sheets = nullptr;
void cleanup_dead_sheet(sheet *s);
void drain_retired_sheets();
TT_RETIRE_DRAIN_HOOK(g_sheet_drain_hook, drain_retired_sheets)
void retire_sheet(sheet *s)
{
    sheet *h = __atomic_load_n(&g_retired_sheets, __ATOMIC_RELAXED);
    do { s->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_sheets, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_sheet_drain_hook);
}
void retire_sheet_list(sheet *list)
{
    if (!list) return;
    sheet *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    sheet *h = __atomic_load_n(&g_retired_sheets, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_sheets, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_sheet_drain_hook);
}
void retire_full_sheet(sheet *s)
{
    sheet *h = __atomic_load_n(&g_retired_full_sheets, __ATOMIC_RELAXED);
    do { s->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_full_sheets, &h, s, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
void retire_full_sheet_list(sheet *list)
{
    if (!list) return;
    sheet *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    sheet *h = __atomic_load_n(&g_retired_full_sheets, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_retired_full_sheets, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
/* Host-only global drain: strictly deletes retired sheets with no guest callbacks or GDI/User32 teardown. */
void drain_retired_sheets()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_sheets, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_sheet_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, [](void *q) { retire_sheet_list(static_cast<sheet *>(q)); }, /*at_end=*/true);
    sheet *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_sheets, (sheet *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        sheet *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}
/* Full-cleanup sheets invoke GDI/User32 and guest LPFNPSPCALLBACK(PSPCB_RELEASE): drain strictly at unlocked propsheet entries. */
WINAPI __attribute__((noinline, cold)) void drain_retired_full_sheets_slow()
{
    if (__builtin_expect(!__atomic_load_n(&g_retired_full_sheets, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo repush(nullptr, [](void *q) { retire_full_sheet_list(static_cast<sheet *>(q)); }, /*at_end=*/true);
    sheet *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_retired_full_sheets, (sheet *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        sheet *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        cleanup_dead_sheet(cur);
    }
    repush.end();
}
inline void drain_retired_full_sheets()
{
    if (__builtin_expect(__atomic_load_n(&g_retired_full_sheets, __ATOMIC_ACQUIRE) != nullptr, 0))
        drain_retired_full_sheets_slow();
}

void unpending_sheet_plain(sheet *s)
{
    tt::PlainLock l(g_pending_sheets_lock);
    for (size_t i = 0; i < g_pending_sheets.size(); i++) {
        if (g_pending_sheets[i] == s) {
            g_pending_sheets[i] = g_pending_sheets.back();
            g_pending_sheets.pop_back();
            break;
        }
    }
}
void unpending_sheet(void *p)
{
    sheet *s = (sheet *)p;
    tt::SysvScopedLock l(g_pending_sheets_lock);
    for (size_t i = 0; i < g_pending_sheets.size(); i++) {
        if (g_pending_sheets[i] == s) {
            g_pending_sheets[i] = g_pending_sheets.back();
            g_pending_sheets.pop_back();
            break;
        }
    }
}
bool claim_pending_sheet(sheet *s)
{
    tt::SysvScopedLock l(g_pending_sheets_lock);
    for (size_t i = 0; i < g_pending_sheets.size(); i++) {
        if (g_pending_sheets[i] == s) {
            g_pending_sheets[i] = g_pending_sheets.back();
            g_pending_sheets.pop_back();
            return true;
        }
    }
    return false;
}
void undo_sheet_busy(void *p)
{
    sheet *s = (sheet *)p;
    if (!s) return;
    bool gone = false;
    {
        tt::PlainLock l(g_sheet_busy_lock);
        gone = !--s->busy && s->dead && s->modeless;
    }
    if (gone) retire_sheet(s);
}
void undo_creating(void *p)
{
    sheet *s = (sheet *)p;
    if (s && !s->creating.empty()) s->creating.pop_back();
}
void cleanup_dead_sheet(sheet *s)
{
    tt::BoxVec<sheet_page> pages;
    if (pages.v) pages.v->swap(s->pages);
    HANDLE bmp = (s->header_bmp && !(s->flags & PSH_USEHBMHEADER)) ? s->header_bmp : nullptr;
    HANDLE wm = (s->watermark && !(s->flags & PSH_USEHBMWATERMARK)) ? s->watermark : nullptr;
    HANDLE ic = (s->icon && !(s->flags & PSH_USEHICON)) ? s->icon : nullptr;
    s->header_bmp = nullptr;
    s->watermark = nullptr;
    s->icon = nullptr;
    delete s;
    if (bmp || wm) {
        UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
        if (bmp) DeleteObject_(bmp);
        if (wm) DeleteObject_(wm);
    }
    if (ic) {
        UI("user32", DestroyIcon, BOOL (WINAPI *)(HANDLE));
        if (DestroyIcon_) DestroyIcon_(ic);
    }
    if (pages.v) for (sheet_page &sp : *pages.v) if (sp.own) destroy_page(sp.pg.get());
}
void undo_propsheet_busy(void *p)
{
    sheet *s = (sheet *)p;
    if (!s) return;
    unpending_sheet_plain(s);
    bool gone = false;
    {
        tt::PlainLock l(g_sheet_busy_lock);
        if (!--s->busy) {
            if (!s->hwnd || s->dead) gone = true;
            else s->modeless = true;   /* let WM_NCDESTROY free s when the window goes */
        }
    }
    if (gone) retire_full_sheet(s);
}
void undo_free_tmpl(void *p)
{
    if (!p) return;
    UI("kernel32", GetProcessHeap, HANDLE (WINAPI *)(void));
    UI("kernel32", HeapFree, BOOL (WINAPI *)(HANDLE, DWORD, void *));
    if (HANDLE h = GetProcessHeap_ ? GetProcessHeap_() : nullptr)
        if (HeapFree_) HeapFree_(h, 0, p);
}
bool creating(sheet *s, page *pg) { return std::find(s->creating.begin(), s->creating.end(), pg) != s->creating.end(); }
sheet *sheet_of(HWND h)
{
    UI("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    return (sheet *)GetPropW_(h, (const WCHAR *)u"PropSheetData");
}
HWND item(HWND dlg, int id) { UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int)); return GetDlgItem_(dlg, id); }
void enable(HWND h, bool on) { UI("user32", EnableWindow, BOOL (WINAPI *)(HWND, BOOL)); if (h) EnableWindow_(h, on); }
void undo_enable_owner(void *p) { enable((HWND)p, true); }
void show(HWND h, bool on) { UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int)); if (h) ShowWindow_(h, on ? 5 : 0); }
void set_text(HWND h, const std::u16string &s) { UI("user32", SetWindowTextW, BOOL (WINAPI *)(HWND, const WCHAR *)); if (h) SetWindowTextW_(h, (const WCHAR *)s.c_str()); }
void set_text_in(HWND h, const void *lp, bool ansi) { tt::Box<std::u16string> t; if (t.p) { *t.p = text_in(lp, ansi); set_text(h, *t.p); } }
LRESULT page_notify(sheet *s, HWND page_hwnd, int code, LPARAM lp)
{
    if (!page_hwnd) return 0;
    tt::GuestScratch<PSHNOTIFY_> psn;
    if (!psn) return 0;
    tt::UnwindUndo psn_u(psn.heap ? (void *)psn.get() : nullptr, tt_heap_free);
    psn->hdr.hwndFrom = s->hwnd; psn->hdr.idFrom = 0; psn->hdr.code = (UINT)code; psn->lParam = lp;
    return send(page_hwnd, 0x004E, 0, (LPARAM)psn.get());
}
void map_dlg(HWND dlg, RECT *r) { UI("user32", MapDialogRect, BOOL (WINAPI *)(HWND, RECT *)); MapDialogRect_(dlg, r); }

/* Wizard97 exterior-page subclass: paint watermark + white background so DefDlgProc's COLOR_BTNFACE doesn't cover it */
LRESULT WINAPI ext_page_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    UI("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    UI("user32", RemovePropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    UI("user32", CallWindowProcW, LRESULT (WINAPI *)(wndproc_t, HWND, UINT, WPARAM, LPARAM));
    UI("user32", CallWindowProcA, LRESULT (WINAPI *)(wndproc_t, HWND, UINT, WPARAM, LPARAM));
    wndproc_t orig = (wndproc_t)GetPropW_(h, (const WCHAR *)u"PropSheetExtOrigProc");
    bool ansi = GetPropW_(h, (const WCHAR *)u"PropSheetExtAnsi") != nullptr;
    auto call_orig = [&]() -> LRESULT {
        if (!orig) return defproc(h, m, wp, lp);
        return ansi ? CallWindowProcA_(orig, h, m, wp, lp) : CallWindowProcW_(orig, h, m, wp, lp);
    };
    if (m == 0x0082 /* WM_NCDESTROY */) {
        RemovePropW_(h, (const WCHAR *)u"PropSheetExtOrigProc");
        RemovePropW_(h, (const WCHAR *)u"PropSheetExtAnsi");
        return call_orig();
    }
    HWND par = parent_of(h);
    sheet *s = par ? sheet_of(par) : nullptr;
    if (s && s->wizard97 && (s->flags & PSH_WATERMARK) && s->watermark) {
        if (m == 0x0014 /* WM_ERASEBKGND */ && wp) {
            HDC dc = (HDC)wp;
            RECT c; client_rect(h, &c);
            gdi g(dc);
            g.fill(c, sysbrush(COLOR_WINDOW));
            struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; } b = {};
            UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *));
            UI("gdi32", CreateCompatibleDC, HDC (WINAPI *)(HDC));
            UI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
            if (GetObjectW_(s->watermark, sizeof b, &b) && b.width > 0 && b.height > 0) {
                if (HDC mem = CreateCompatibleDC_(dc)) {
                    gdi gm(mem);
                    HANDLE o = gm.select(s->watermark);
                    int cw = c.right - c.left, ch = c.bottom - c.top;
                    if (s->flags & PSH_STRETCHWATERMARK) {
                        UI("gdi32", StretchBlt, BOOL (WINAPI *)(HDC, int, int, int, int, HDC, int, int, int, int, DWORD));
                        if (StretchBlt_) StretchBlt_(dc, 0, 0, cw, ch, mem, 0, 0, b.width, b.height, 0x00CC0020);
                    } else {
                        g.blit(0, 0, std::min<int>(b.width, cw), std::min<int>(b.height, ch), mem, 0, 0);
                    }
                    gm.select(o);
                    DeleteDC_(mem);
                }
            }
            return 1;
        }
        if (m == 0x0138 /* WM_CTLCOLORSTATIC */ || m == 0x0135 /* WM_CTLCOLORBTN */) {
            LRESULT r = call_orig();
            if (r == (LRESULT)sysbrush(COLOR_BTNFACE)) {
                if (HDC dc = (HDC)wp) {
                    UI("gdi32", SetBkColor, DWORD (WINAPI *)(HDC, DWORD));
                    if (SetBkColor_) SetBkColor_(dc, syscolor(COLOR_WINDOW));
                }
                return (LRESULT)sysbrush(COLOR_WINDOW);
            }
            return r;
        }
    }
    return call_orig();
}

int page_index(sheet *s, page *pg);
struct sheet_sizes { int max_w = 0, max_ext_h = 0, max_int_h = 0; bool has_ext = false, has_int = false; };
/* the largest page dimensions in pixels, mapping each page with its own DS_SETFONT base units */
sheet_sizes max_page_sizes(sheet *s)
{
    sheet_sizes sz;
    for (sheet_page &sp : s->pages) {
        size_t lim = MAX_TEMPLATE_BYTES_;
        const BYTE *t = page_template(sp.pg.get(), &lim);
        if (!t) continue;
        int w, h, xb, yb;
        template_dims(t, &w, &h, lim);
        template_base_units(t, lim, &xb, &yb);
        int pw = muldiv(w, xb, 4), ph = muldiv(h, yb, 8);
        sz.max_w = std::max(sz.max_w, pw);
        if (s->wizard97 && (sp.pg->p()->dwFlags & PSP_HIDEHEADER)) {
            sz.max_ext_h = std::max(sz.max_ext_h, ph);
            sz.has_ext = true;
        } else {
            sz.max_int_h = std::max(sz.max_int_h, ph);
            sz.has_int = true;
        }
    }
    if (!sz.max_w) {
        RECT r = { 0, 0, s->wizard ? 317 : 212, s->wizard ? 143 : 188 };   /* the system's default sizes */
        map_dlg(s->hwnd, &r);
        sz.max_w = r.right;
        sz.max_int_h = r.bottom;
        sz.has_int = true;
    }
    return sz;
}

/* slot i if it still holds pg without a window, else the first such slot: the same HPROPSHEETPAGE may sit in the
   sheet twice, so a first-match lookup would hit the other copy */
int bare_slot(sheet *s, page *pg, int i)
{
    if (i >= 0 && i < (int)s->pages.size() && s->pages[(size_t)i].pg.get() == pg && !s->pages[(size_t)i].hwnd) return i;
    for (size_t j = 0; j < s->pages.size(); j++) if (s->pages[j].pg.get() == pg && !s->pages[j].hwnd) return (int)j;
    return -1;
}

/* PSPCB_CREATE and the page's WM_INITDIALOG run program code that may add or remove pages (the vector
   reallocates, slots shift, pg may be freed): no reference into s->pages is held across them */
HWND create_page_window(sheet *s, int i)
{
    if (s->pages[(size_t)i].hwnd) return s->pages[(size_t)i].hwnd;
    tt::Box<std::shared_ptr<page>> pg_ref;
    if (pg_ref.p) *pg_ref.p = s->pages[(size_t)i].pg;
    if (!pg_ref.p || !*pg_ref.p) return nullptr;
    page *pg = pg_ref.p->get();
    size_t lim = MAX_TEMPLATE_BYTES_;
    const BYTE *t = page_template(pg, &lim);
    if (!t || creating(s, pg)) return nullptr;
    PROPSHEETPAGE_ *p = pg->p();
    size_t n = template_size(t, lim);
    if (!n) return nullptr;
    BYTE *copy = (BYTE *)malloc(n);
    if (!copy) return nullptr;
    tt::UnwindUndo u_copy(copy, free);
    struct CopyFree { BYTE *p; tt::UnwindUndo &u; ~CopyFree() { u.end(); free(p); } } copy_g{ copy, u_copy };
    if (!tt_peek_copy(copy, t, n)) return nullptr;
    const WORD *w = (const WORD *)copy;
    bool ex = w[0] == 1 && w[1] == 0xFFFF;
    DWORD *style = (DWORD *)(copy + (ex ? 12 : 0));
    /* a child of the sheet: no caption, frame or popup bits */
    *style &= ~(0x80000000u /* WS_POPUP */ | 0x00C00000u /* WS_CAPTION */ | 0x00080000u /* WS_SYSMENU */ | 0x10000000u /* WS_VISIBLE */ |
                0x08000000u /* WS_DISABLED */ | 0x00040000u /* WS_THICKFRAME */ | 0x80u /* DS_MODALFRAME */ | 0x800u /* DS_CENTER */);
    *style |= 0x40000000u /* WS_CHILD */ | 0x400u /* DS_CONTROL */ | 0x4u /* DS_3DLOOK */ | 0x04000000u /* WS_CLIPSIBLINGS */;
    if (!tt::try_vec_grow(s->creating, s->creating.size() + 1u)) return nullptr;
    tt::UnwindUndo u_creating(s, undo_creating);   /* s outlives this: sheet_proc frames keep it (busy) */
    s->creating.push_back(pg);
    struct pop_creating {
        sheet *s; tt::UnwindUndo &u;
        ~pop_creating() { u.end(); undo_creating(s); }
    } m{ s, u_creating };
    if ((p->dwFlags & PSP_USECALLBACK) && p->pfnCallback && !call_page_cb(p->pfnCallback, s->hwnd, PSPCB_CREATE, p)) return nullptr;
    if (page_index(s, pg) < 0) return nullptr;   /* removed (and freed) by the callback */
    HWND h;
    if (pg->ansi) { UI("user32", CreateDialogIndirectParamA, HWND (WINAPI *)(HINSTANCE, const void *, HWND, DLGPROC_, LPARAM));
                    h = CreateDialogIndirectParamA_(p->hInstance, copy, s->hwnd, (DLGPROC_)p->pfnDlgProc, (LPARAM)p); }
    else { UI("user32", CreateDialogIndirectParamW, HWND (WINAPI *)(HINSTANCE, const void *, HWND, DLGPROC_, LPARAM));
           h = CreateDialogIndirectParamW_(p->hInstance, copy, s->hwnd, (DLGPROC_)p->pfnDlgProc, (LPARAM)p); }
    if (!h) return nullptr;
    int k = bare_slot(s, pg, i);   /* overwriting another slot's hwnd would orphan its window */
    if (k < 0) {   /* removed meanwhile (the creating guard keeps nested calls from making a second window) */
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        DestroyWindow_(h);
        return nullptr;
    }
    s->pages[(size_t)k].hwnd = h;
    if (s->wizard97 && (pg->p()->dwFlags & PSP_HIDEHEADER) && (s->flags & PSH_WATERMARK) && s->watermark) {
        UI("user32", SetPropW, BOOL (WINAPI *)(HWND, const WCHAR *, HANDLE));
        UI("user32", IsWindowUnicode, BOOL (WINAPI *)(HWND));
        UI("user32", SetWindowLongPtrW, LONG_PTR (WINAPI *)(HWND, int, LONG_PTR));
        UI("user32", SetWindowLongPtrA, LONG_PTR (WINAPI *)(HWND, int, LONG_PTR));
        bool page_ansi = IsWindowUnicode_ ? !IsWindowUnicode_(h) : pg->ansi;
        LONG_PTR orig = page_ansi ? SetWindowLongPtrA_(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)ext_page_proc)
                                  : SetWindowLongPtrW_(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)ext_page_proc);
        if (orig && tt_builtin_thunk_target((const void *)orig) != (const void *)ext_page_proc) {
            SetPropW_(h, (const WCHAR *)u"PropSheetExtOrigProc", (HANDLE)orig);
            if (page_ansi) SetPropW_(h, (const WCHAR *)u"PropSheetExtAnsi", (HANDLE)1);
        }
    }
    if (comctl_v6_active() && !s->wizard) {
        UI("uxtheme", EnableThemeDialogTexture, LONG (WINAPI *)(HWND, DWORD));
        if (EnableThemeDialogTexture_) EnableThemeDialogTexture_(h, 6 /* ETDT_ENABLETAB */);
    }
    RECT r = s->page_rect;
    if (s->wizard97 && (pg->p()->dwFlags & PSP_HIDEHEADER)) r.top = 0;
    set_window_pos(h, nullptr /* HWND_TOP */, r.left, r.top, r.right - r.left, r.bottom - r.top, 0);
    return h;
}

void update_header(sheet *s)
{
    if (!s->wizard97 || !s->header_h) return;
    RECT r = { 0, 0, 0, s->header_h };
    RECT c; client_rect(s->hwnd, &c); r.right = c.right;
    invalidate_rect(s->hwnd, r);
}

void query_initial_focus(sheet *s, HWND page_hwnd)
{
    if (!page_hwnd) return;
    UI("user32", GetNextDlgTabItem, HWND (WINAPI *)(HWND, HWND, BOOL));
    UI("user32", SetFocus, HWND (WINAPI *)(HWND));
    HWND def_ctrl = GetNextDlgTabItem_(page_hwnd, nullptr, FALSE);
    HWND target = (HWND)(ULONG_PTR)page_notify(s, page_hwnd, PSN_QUERYINITIALFOCUS, (LPARAM)def_ctrl);
    if (s->dead) return;
    if (!target) target = def_ctrl;
    if (!target && s->wizard) {
        LRESULT d = send(s->hwnd, 0x0400 /* DM_GETDEFID */, 0, 0);
        if (s->dead) return;
        if (UI_HIWORD(d) == 0x534B /* DC_HASDEFID */) target = item(s->hwnd, UI_LOWORD(d));
    }
    if (target) SetFocus_(target);
}
void wizard_buttons(sheet *s, DWORD f);
bool show_page(sheet *s, int i)
{
    if (i < 0 || i >= (int)s->pages.size()) return false;
    if (i == s->active && s->pages[(size_t)i].hwnd) return true;
    tt::Box<std::shared_ptr<page>> pg_ref;
    if (pg_ref.p) *pg_ref.p = s->pages[(size_t)i].pg;
    if (!pg_ref.p || !*pg_ref.p) return false;
    page *pg = pg_ref.p->get();
    HWND h = create_page_window(s, i);
    if (!h || (i = page_index(s, pg)) < 0) return false;
    if (s->active >= 0 && s->active < (int)s->pages.size() && s->active != i) show(s->pages[(size_t)s->active].hwnd, false);
    if ((i = page_index(s, pg)) < 0) return false;
    s->active = i;
    if (s->tab) send(s->tab, 0x130C /* TCM_SETCURSEL */, (WPARAM)i, 0);
    if (s->wizard) {
        tt::Box<std::u16string> t;
        if (t.p) {
            *t.p = pg->title;
            if (t.p->empty()) { size_t lim = MAX_TEMPLATE_BYTES_; const BYTE *tp = page_template(pg, &lim); if (tp) *t.p = template_caption(tp, lim); }
            if (!t.p->empty()) { set_text(s->hwnd, *t.p); if (s->dead) return false; }
        }
    }
    show(h, true);
    if (s->wizard) update_header(s);
    if (s->shown) query_initial_focus(s, h);
    return true;
}

void remove_page(sheet *s, int i);
/* PSN_KILLACTIVE to the current page, PSN_SETACTIVE to page i; wizards follow a page id answer */
bool set_cur_sel(sheet *s, int i, bool notify_kill)
{
    if (i < 0 || i >= (int)s->pages.size()) return false;
    tt::Box<std::shared_ptr<page>> pg_ref;
    if (pg_ref.p) *pg_ref.p = s->pages[(size_t)i].pg;   /* indices go stale across notifications: track the page itself */
    if (!pg_ref.p || !*pg_ref.p) return false;
    page *pg = pg_ref.p->get();
    if (notify_kill && s->active >= 0 && s->active != i && page_notify(s, s->pages[(size_t)s->active].hwnd, PSN_KILLACTIVE, 0)) return false;
    tt::Box<std::unordered_set<page *>> visited;
    if (!visited.p) return false;
    for (;;) {
        if ((i = page_index(s, pg)) < 0 || creating(s, pg)) return false;   /* asked from the page's own creation */
        if (visited.p->count(pg)) break;
        if (!tt::try_hash_insert_probe(*visited.p)) return false;
        visited.p->insert(pg);
        if (!create_page_window(s, i)) {
            remove_page(s, bare_slot(s, pg, i));   /* the failed slot, not a duplicate that has its window */
            return true;
        }
        if ((i = page_index(s, pg)) < 0) return false;
        LRESULT r = page_notify(s, s->pages[(size_t)i].hwnd, PSN_SETACTIVE, 0);
        if ((i = page_index(s, pg)) < 0) return false;
        if (r == 0) break;
        if (r == -1) {   /* refused: a wizard skips to the neighbour in the direction it was going */
            int dir = i >= s->active ? 1 : -1;
            i += dir;
            if (!s->wizard || i < 0 || i >= (int)s->pages.size()) return false;
            *pg_ref.p = s->pages[(size_t)i].pg; pg = pg_ref.p->get();
            continue;
        }
        int found = -1;   /* a page's resource id */
        for (size_t k = 0; k < s->pages.size(); k++) if ((LRESULT)(ULONG_PTR)s->pages[k].pg->p()->pszTemplate == r) found = (int)k;
        if (found < 0 || found == i) break;
        i = found;
        *pg_ref.p = s->pages[(size_t)i].pg; pg = pg_ref.p->get();
    }
    show_page(s, i);
    return true;
}

/* the sheet still has a current page: program code run by a notification may have destroyed it (WM_NCDESTROY) */
bool live(sheet *s) { return !s->dead && s->active >= 0 && s->active < (int)s->pages.size(); }
LRESULT apply(sheet *s, LPARAM lp)
{
    if (!live(s)) return FALSE;
    if (page_notify(s, s->pages[(size_t)s->active].hwnd, PSN_KILLACTIVE, 0) || s->dead) return FALSE;
    for (size_t i = 0; i < s->pages.size(); i++) {
        if (!s->pages[i].hwnd) continue;
        LRESULT r = page_notify(s, s->pages[i].hwnd, PSN_APPLY, lp);
        if (s->dead) return FALSE;
        if (r == PSNRET_INVALID) { set_cur_sel(s, (int)i, false); return FALSE; }
        if (r == PSNRET_INVALID_NOCHANGEPAGE) return FALSE;
    }
    if (lp) s->active_valid = false;
    else if (live(s)) {
        HWND cur = s->pages[(size_t)s->active].hwnd;
        page_notify(s, cur, PSN_SETACTIVE, 0);
        query_initial_focus(s, cur);
    }
    s->changed = false;
    s->changed_pages.clear();
    enable(item(s->hwnd, IDC_APPLY_BUTTON), false);
    return TRUE;
}
void finish(sheet *s)
{
    if (s->result == 0) s->result = 1 /* IDOK */;
    if (s->modeless) s->active_valid = false; else s->ended = true;
}
void cancel(sheet *s, LPARAM lp)
{
    if (!live(s)) { if (s->modeless) s->active_valid = false; else s->ended = true; return; }
    if (page_notify(s, s->pages[(size_t)s->active].hwnd, PSN_QUERYCANCEL, 0) || s->dead) return;
    for (size_t i = 0; i < s->pages.size(); i++) if (s->pages[i].hwnd) page_notify(s, s->pages[i].hwnd, PSN_RESET, lp);
    if (s->modeless) s->active_valid = false; else s->ended = true;
}
void back(sheet *s)
{
    if (!live(s)) return;
    LRESULT r = page_notify(s, s->pages[(size_t)s->active].hwnd, PSN_WIZBACK, 0);
    if (r == -1 || !live(s)) return;
    int idx = s->active - 1;
    if (r) for (size_t k = 0; k < s->pages.size(); k++) if ((LRESULT)(ULONG_PTR)s->pages[k].pg->p()->pszTemplate == r) idx = (int)k;
    if (idx >= 0) {
        if (!set_cur_sel(s, idx, true)) return;
        HWND bk = item(s->hwnd, IDC_BACK_BUTTON);
        if (bk && enabled(bk)) send(s->hwnd, 0x0401 /* DM_SETDEFID */, IDC_BACK_BUTTON, 0);
    }
}
void next(sheet *s)
{
    if (!live(s)) return;
    LRESULT r = page_notify(s, s->pages[(size_t)s->active].hwnd, PSN_WIZNEXT, 0);
    if (r == -1 || !live(s)) return;
    int idx = s->active + 1;
    if (r) for (size_t k = 0; k < s->pages.size(); k++) if ((LRESULT)(ULONG_PTR)s->pages[k].pg->p()->pszTemplate == r) idx = (int)k;
    if (idx < (int)s->pages.size()) {
        if (!set_cur_sel(s, idx, true)) return;
        HWND nx = item(s->hwnd, IDC_NEXT_BUTTON);
        if (nx && enabled(nx)) send(s->hwnd, 0x0401 /* DM_SETDEFID */, IDC_NEXT_BUTTON, 0);
    }
}
void wiz_finish(sheet *s)
{
    if (!live(s)) return;
    if (page_notify(s, s->pages[(size_t)s->active].hwnd, PSN_WIZFINISH, 0) || s->dead) return;
    finish(s);
}

void wizard_buttons(sheet *s, DWORD f)
{
    enable(item(s->hwnd, IDC_BACK_BUTTON), f & PSWIZB_BACK);
    enable(item(s->hwnd, IDC_NEXT_BUTTON), f & PSWIZB_NEXT);
    HWND fin = item(s->hwnd, IDC_FINISH_BUTTON), nx = item(s->hwnd, IDC_NEXT_BUTTON);
    UI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
    if (f & (PSWIZB_FINISH | PSWIZB_DISABLEDFINISH)) {
        if (!(s->flags & PSH_WIZARDHASFINISH)) { show(nx, false); show(fin, true); }
        enable(fin, (f & PSWIZB_FINISH) != 0);
        send(s->hwnd, 0x0401 /* DM_SETDEFID */, IDC_FINISH_BUTTON, 0);
    } else {
        if (!(s->flags & PSH_WIZARDHASFINISH)) { show(fin, false); show(nx, true); }
        else enable(fin, false);
        send(s->hwnd, 0x0401, (f & PSWIZB_NEXT) ? IDC_NEXT_BUTTON : IDCANCEL_, 0);
    }
}

void press(sheet *s, int btn)
{
    if (s->h.dwFlags & PSH_USECALLBACK && s->h.pfnCallback) call_sheet_cb(s->h.pfnCallback, s->hwnd, PSCB_BUTTONPRESSED, btn);
    if (s->dead) return;
    switch (btn) {
    case PSBTN_BACK: back(s); break;
    case PSBTN_NEXT: next(s); break;
    case PSBTN_FINISH: wiz_finish(s); break;
    case PSBTN_OK: if (apply(s, 1)) finish(s); break;
    case PSBTN_APPLYNOW: apply(s, 0); break;
    case PSBTN_CANCEL: cancel(s, 0); break;
    case PSBTN_HELP: if (live(s)) page_notify(s, s->pages[(size_t)s->active].hwnd, PSN_HELP, 0); break;
    }
}

int page_index(sheet *s, page *pg) { for (size_t i = 0; i < s->pages.size(); i++) if (s->pages[i].pg.get() == pg) return (int)i; return -1; }
int hwnd_index(sheet *s, HWND h) { for (size_t i = 0; i < s->pages.size(); i++) if (s->pages[i].hwnd == h && h) return (int)i; return -1; }

void add_tab(sheet *s, int at)
{
    if (!s->tab) return;
    page *pg = s->pages[(size_t)at].pg.get();
    tt::Box<std::u16string> t;
    if (!t.p) return;
    *t.p = pg->title;
    if (t.p->empty()) { size_t lim = MAX_TEMPLATE_BYTES_; const BYTE *tp = page_template(pg, &lim); if (tp) *t.p = template_caption(tp, lim); }
    size_t wbytes = 0;
    if (!tt::checked_mul(t.p->size() + 1u, sizeof(WCHAR), &wbytes)) return;
    WCHAR *wtxt = static_cast<WCHAR *>(tt_heap_alloc(wbytes, true));
    if (!wtxt) return;
    tt::UnwindUndo wtxt_u(wtxt, tt_heap_free);
    if (!t.p->empty()) memcpy(wtxt, t.p->data(), t.p->size() * sizeof(WCHAR));
    tt::GuestScratch<TCITEM_> ti;
    if (ti) {
        tt::UnwindUndo ti_u(ti.heap ? (void *)ti.get() : nullptr, tt_heap_free);
        ti->mask = 1 /* TCIF_TEXT */; ti->pszText = wtxt;
        send(s->tab, 0x133E /* TCM_INSERTITEMW */, (WPARAM)at, (LPARAM)ti.get());
    }
    wtxt_u.end();
    tt_heap_free(wtxt);
}
void remove_page(sheet *s, int i)
{
    if (i < 0 || i >= (int)s->pages.size()) return;
    UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
    tt::Box<std::shared_ptr<page>> pg_ref;
    if (pg_ref.p) *pg_ref.p = s->pages[(size_t)i].pg;
    if (!pg_ref.p || !*pg_ref.p) return;
    page *pg = pg_ref.p->get();
    if (i == s->active && s->pages.size() > 1) set_cur_sel(s, i + 1 < (int)s->pages.size() ? i + 1 : i - 1, false);
    if (s->dead) return;   /* WM_NCDESTROY destroyed every page */
    if (i >= (int)s->pages.size() || s->pages[(size_t)i].pg.get() != pg) i = page_index(s, pg);   /* slots shifted */
    if (i < 0) return;   /* the program removed it while the sheet switched away */
    HWND sp_hwnd = s->pages[(size_t)i].hwnd;
    bool sp_own = s->pages[(size_t)i].own;
    s->pages.erase(s->pages.begin() + i);   /* out of the sheet before the page's WM_DESTROY runs program code */
    if (s->tab) send(s->tab, 0x1308 /* TCM_DELETEITEM */, (WPARAM)i, 0);
    if (s->active > i) s->active--;
    else if (s->active == i) s->active = s->pages.empty() ? -1 : std::min(s->active, (int)s->pages.size() - 1);
    if (s->active >= 0 && s->tab) send(s->tab, 0x130C, (WPARAM)s->active, 0);
    if (s->pages.empty() && !s->modeless) s->ended = true;
    if (sp_hwnd) DestroyWindow_(sp_hwnd);
    if (sp_own && page_index(s, pg) < 0) destroy_page(pg);   /* a duplicate slot still uses it */
}

void layout(sheet *s)
{
    UI("user32", AdjustWindowRectEx, BOOL (WINAPI *)(RECT *, DWORD, BOOL, DWORD));
    sheet_sizes sz = max_page_sizes(s);
    SIZE ps = { sz.max_w, sz.max_int_h };
    RECT m = { 0, 0, 4, 4 }; map_dlg(s->hwnd, &m);   /* margins: 4 dialog units */
    RECT bs = { 0, 0, 50, 14 }; map_dlg(s->hwnd, &bs);
    int mx = m.right, my = m.bottom, bw = bs.right, bh = bs.bottom, cw, ch;
    if (!s->wizard) {
        tt::GuestScratch<RECT> tr;
        if (!tr) return;
        tt::UnwindUndo tr_u(tr.heap ? (void *)tr.get() : nullptr, tt_heap_free);
        *tr.get() = { 0, 0, ps.cx, ps.cy };
        send(s->tab, 0x1328 /* TCM_ADJUSTRECT */, TRUE, (LPARAM)tr.get());
        int tw = tr->right - tr->left, th = tr->bottom - tr->top;
        set_window_pos(s->tab, nullptr, mx, my, tw, th, 0x0014);
        *tr.get() = { 0, 0, tw, th };
        send(s->tab, 0x1328, FALSE, (LPARAM)tr.get());
        s->page_rect = { mx + tr->left, my + tr->top, mx + tr->left + ps.cx, my + tr->top + ps.cy };
        cw = mx + tw + mx;
        int by = my + th + my;
        ch = by + bh + my;
        int ids[4] = { IDOK_, IDCANCEL_, IDC_APPLY_BUTTON, IDHELP_ }, x = cw - mx;
        bool has_help = (s->flags & PSH_HASHELP) != 0;
        for (const sheet_page &sp : s->pages) if (sp.pg && (sp.pg->p()->dwFlags & 0x0020 /* PSP_HASHELP */)) has_help = true;
        bool vis[4] = { true, true, !(s->flags & PSH_NOAPPLYNOW), has_help };
        for (int k = 3; k >= 0; k--) {
            HWND b = item(s->hwnd, ids[k]);
            if (!vis[k]) {
                show(b, false);
                if (k == 3) set_window_pos(b, nullptr, cw, by, bw, bh, 0x0014);
                continue;
            }
            x -= bw;
            set_window_pos(b, nullptr, x, by, bw, bh, 0x0014);
            x -= mx;
        }
    } else {
        s->header_h = 0;
        if (s->wizard97 && (s->flags & PSH_HEADER)) { RECT hr = { 0, 0, 0, 36 }; map_dlg(s->hwnd, &hr); s->header_h = hr.bottom; }
        if (s->wizard97) {
            int total_h = std::max(sz.max_ext_h, sz.has_int ? s->header_h + sz.max_int_h : 0);
            s->page_rect = { 0, s->header_h, sz.max_w, total_h };
        } else {
            s->page_rect = { mx * 2, my * 2, mx * 2 + ps.cx, my * 2 + ps.cy };
        }
        cw = s->page_rect.right + (s->wizard97 ? 0 : mx * 2);
        int ly = s->page_rect.bottom + my;
        set_window_pos(item(s->hwnd, IDC_SUNKEN_LINE), nullptr, 0, ly, cw, 2, 0x0014);
        int by = ly + 2 + my;
        ch = by + bh + my;
        int x = cw - mx;
        HWND help = item(s->hwnd, IDHELP_);
        if (s->flags & (PSH_HASHELP | PSH_WIZARDCONTEXTHELP)) { x -= bw; set_window_pos(help, nullptr, x, by, bw, bh, 0x0014); x -= mx; } else show(help, false);
        x -= bw; set_window_pos(item(s->hwnd, IDCANCEL_), nullptr, x, by, bw, bh, 0x0014); x -= mx;
        if (s->flags & PSH_WIZARDHASFINISH) { x -= bw; set_window_pos(item(s->hwnd, IDC_FINISH_BUTTON), nullptr, x, by, bw, bh, 0x0014); x -= mx; }
        x -= bw; set_window_pos(item(s->hwnd, IDC_NEXT_BUTTON), nullptr, x, by, bw, bh, 0x0014);
        if (!(s->flags & PSH_WIZARDHASFINISH)) set_window_pos(item(s->hwnd, IDC_FINISH_BUTTON), nullptr, x, by, bw, bh, 0x0014);
        x -= bw; set_window_pos(item(s->hwnd, IDC_BACK_BUTTON), nullptr, x, by, bw, bh, 0x0014);
    }
    RECT wr = { 0, 0, cw, ch };
    tt_window *w = tt_window_get(s->hwnd);
    AdjustWindowRectEx_(&wr, w ? w->style : 0, FALSE, w ? w->exstyle : 0);
    RECT cur; window_rect(s->hwnd, &cur);
    int x = cur.left, y = cur.top;
    if (s->parent) {   /* centred on the owner */
        RECT pr; window_rect(s->parent, &pr);
        x = pr.left + ((pr.right - pr.left) - (wr.right - wr.left)) / 2; y = pr.top + ((pr.bottom - pr.top) - (wr.bottom - wr.top)) / 2;
    }
    set_window_pos(s->hwnd, nullptr, x, y, wr.right - wr.left, wr.bottom - wr.top, 0x0014);
    if (s->dead) return;
    /* Snapshot page windows before set_window_pos: guest WM_SIZE/WM_WINDOWPOSCHANGED may mutate s->pages or destroy s. */
    struct page_snap { HWND h; bool ext; };
    tt::BoxVec<page_snap> snap;
    if (!snap.v) return;
    snap.v->reserve(s->pages.size());
    for (sheet_page &sp : s->pages) {
        if (sp.hwnd) snap.v->push_back({ sp.hwnd, (bool)(s->wizard97 && (sp.pg->p()->dwFlags & PSP_HIDEHEADER)) });
    }
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    for (const page_snap &ps : *snap.v) {
        if (s->dead) return;
        if (IsWindow_ && !IsWindow_(ps.h)) continue;
        RECT pr = s->page_rect;
        if (ps.ext) pr.top = 0;
        set_window_pos(ps.h, nullptr, pr.left, pr.top, pr.right - pr.left, pr.bottom - pr.top, 0x0014);
    }
}

void paint_header(sheet *s, HDC dc)
{
    if (!s->wizard97 || !s->header_h || s->active < 0) return;
    page *pg = s->pages[(size_t)s->active].pg.get();
    if (pg->p()->dwFlags & PSP_HIDEHEADER) return;
    gdi g(dc);
    RECT c; client_rect(s->hwnd, &c);
    RECT hr = { 0, 0, c.right, s->header_h };
    g.fill(hr, sysbrush(COLOR_WINDOW));
    g.line(0, s->header_h - 2, c.right, s->header_h - 1, syscolor(COLOR_BTNSHADOW));
    g.line(0, s->header_h - 1, c.right, s->header_h, syscolor(COLOR_BTNHIGHLIGHT));
    int right = c.right - 8;
    if (s->header_bmp) {
        struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; } b = {};
        UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *)); UI("gdi32", CreateCompatibleDC, HDC (WINAPI *)(HDC)); UI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
        if (GetObjectW_(s->header_bmp, sizeof b, &b)) {
            HDC mem = CreateCompatibleDC_(dc);
            gdi gm(mem); HANDLE o = gm.select(s->header_bmp);
            int bx = c.right - b.width - 4, byy = (s->header_h - 2 - b.height) / 2;
            g.blit(bx, byy, b.width, b.height, mem, 0, 0);
            gm.select(o); DeleteDC_(mem);
            right = bx - 4;
        }
    }
    g.mode(1);
    g.fg(syscolor(COLOR_WINDOWTEXT));
    HANDLE of = g.select(s->header_font ? s->header_font : default_font());
    RECT t = { 22, 6, right, s->header_h / 2 };
    g.text(pg->header_title, t, 0x20 | 0x800);
    g.select(default_font());
    RECT st = { 44, s->header_h / 2 - 2, right, s->header_h - 4 };
    g.text(pg->header_sub, st, 0x10 | 0x800);
    g.select(of);
}

INT_PTR sheet_msg(sheet *s, HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    auto result = [h](LRESULT r) { set_long(h, DWLP_MSGRESULT, (LONG)r); UI("user32", SetWindowLongPtrW, LONG_PTR (WINAPI *)(HWND, int, LONG_PTR)); SetWindowLongPtrW_(h, DWLP_MSGRESULT, r); return (INT_PTR)TRUE; };
    switch (m) {
    case 0x0110: {   /* WM_INITDIALOG */
        if (!s) return FALSE;
        UI("user32", SetPropW, BOOL (WINAPI *)(HWND, const WCHAR *, HANDLE));
        SetPropW_(h, (const WCHAR *)u"PropSheetData", (HANDLE)s);
        s->hwnd = h;
        s->tab = item(h, IDC_TABCONTROL);
        if (s->wizard97) {
            UI("gdi32", CreateFontW, HANDLE (WINAPI *)(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, const WCHAR *));
            s->header_font = CreateFontW_(-11, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 0, 0, (const WCHAR *)u"MS Shell Dlg");
        }
        for (size_t i = 0; i < s->pages.size(); i++) add_tab(s, (int)i);
        set_text(h, s->caption);
        if (s->icon) {
            send(h, 0x0080 /* WM_SETICON */, 1 /* ICON_BIG */, (LPARAM)s->icon);
            send(h, 0x0080 /* WM_SETICON */, 0 /* ICON_SMALL */, (LPARAM)s->icon);
        }
        if (!s->dead && (s->h.dwFlags & PSH_USECALLBACK) && s->h.pfnCallback) call_sheet_cb(s->h.pfnCallback, h, PSCB_INITIALIZED, 0);
        if (s->dead) return FALSE;
        layout(s);
        if (s->dead) return FALSE;
        send(h, 0x0402 /* DM_REPOSITION */, 0, 0);
        if (s->dead) return FALSE;
        for (size_t i = 0; i < s->pages.size(); i++) if (s->pages[i].pg->p()->dwFlags & PSP_PREMATURE) create_page_window(s, (int)i);
        enable(item(h, IDC_APPLY_BUTTON), false);
        if (s->wizard) wizard_buttons(s, PSWIZB_BACK | PSWIZB_NEXT);
        s->initializing = false;
        int try_idx = s->start;
        while (!s->pages.empty()) {
            if (try_idx < 0 || try_idx >= (int)s->pages.size()) try_idx = 0;
            size_t before = s->pages.size();
            if (set_cur_sel(s, try_idx, false) && s->active >= 0) break;
            /* Page dialog creation failed (e.g. bad control class): drop failed page if not already removed */
            if (s->pages.size() == before) remove_page(s, try_idx);
        }
        if (s->active < 0 && !s->modeless) {
            s->ended = true;
            s->result = 0;
        } else if (live(s) && s->pages[(size_t)s->active].hwnd) {
            UI("user32", GetNextDlgTabItem, HWND (WINAPI *)(HWND, HWND, BOOL));
            UI("user32", SetFocus, HWND (WINAPI *)(HWND));
            HWND target = GetNextDlgTabItem_(s->pages[(size_t)s->active].hwnd, nullptr, FALSE);
            if (!target && s->wizard) {
                LRESULT d = send(h, 0x0400 /* DM_GETDEFID */, 0, 0);
                if (!s->dead && UI_HIWORD(d) == 0x534B /* DC_HASDEFID */) target = item(h, UI_LOWORD(d));
            }
            if (!s->dead && target) { SetFocus_(target); return FALSE; }
        }
        return TRUE;
    }
    case 0x000F: { if (!s || !s->wizard97) return FALSE; painter p(h); if (p.dc) paint_header(s, p.dc); return TRUE; }
    case 0x0111: {   /* WM_COMMAND */
        if (!s) return FALSE;
        switch (UI_LOWORD(wp)) {
        case IDOK_: press(s, PSBTN_OK); break;
        case IDCANCEL_: press(s, PSBTN_CANCEL); break;
        case IDC_APPLY_BUTTON: press(s, PSBTN_APPLYNOW); break;
        case IDHELP_: press(s, PSBTN_HELP); break;
        case IDC_BACK_BUTTON: press(s, PSBTN_BACK); break;
        case IDC_NEXT_BUTTON: press(s, PSBTN_NEXT); break;
        case IDC_FINISH_BUTTON: press(s, PSBTN_FINISH); break;
        default: return FALSE;
        }
        if (s->modeless && !s->active_valid) { /* the application destroys a modeless sheet */ }
        return TRUE;
    }
    case 0x004E: {   /* WM_NOTIFY from the tab control */
        if (!s) return FALSE;
        NMHDR_ *nm = (NMHDR_ *)lp;
        if (!s->tab || !nm || !tt_mem_readable(nm, sizeof(*nm)) || nm->hwndFrom != s->tab || s->initializing) return FALSE;   /* the first tab inserted selects itself */
        if ((int)nm->code == TCN_SELCHANGING_) {
            bool refuse = live(s) && page_notify(s, s->pages[(size_t)s->active].hwnd, PSN_KILLACTIVE, 0);
            return result(refuse);
        }
        if ((int)nm->code == TCN_SELCHANGE_) {
            int i = (int)send(s->tab, 0x130B /* TCM_GETCURSEL */, 0, 0);
            if (!set_cur_sel(s, i, false) && !s->dead) send(s->tab, 0x130C, (WPARAM)s->active, 0);
            return TRUE;
        }
        return FALSE;
    }
    case 0x0010: if (s) press(s, PSBTN_CANCEL); return TRUE;   /* WM_CLOSE */
    case 0x0082: {   /* WM_NCDESTROY */
        if (!s) return FALSE;
        UI("user32", RemovePropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
        UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
        RemovePropW_(h, (const WCHAR *)u"PropSheetData");
        if (s->header_font) DeleteObject_(s->header_font);
        s->header_font = nullptr;
        if (s->header_bmp && !(s->flags & PSH_USEHBMHEADER)) DeleteObject_(s->header_bmp);   /* ours: loaded from the resource */
        s->header_bmp = nullptr;
        if (s->watermark && !(s->flags & PSH_USEHBMWATERMARK)) DeleteObject_(s->watermark);
        s->watermark = nullptr;
        if (s->icon && !(s->flags & PSH_USEHICON)) {
            UI("user32", DestroyIcon, BOOL (WINAPI *)(HANDLE));
            if (DestroyIcon_) DestroyIcon_(s->icon);
        }
        s->icon = nullptr;
        tt::BoxVec<sheet_page> pages;
        if (pages.v) pages.v->swap(s->pages);   /* empty before PSPCB_RELEASE callbacks run */
        s->active = -1;
        {
            tt::SysvScopedLock l(g_sheet_busy_lock);
            s->dead = true;   /* sheet_proc frees a modeless sheet once no frame uses it */
        }
        if (pages.v) for (sheet_page &sp : *pages.v) if (sp.own) destroy_page(sp.pg.get());
        return FALSE;
    }
    }
    if (!s || m < 0x0400 + 101 || m > 0x0400 + 140) return FALSE;
    switch (m) {
    case 0x0400 + 101: {   /* PSM_SETCURSEL: page handle if valid, else index */
        int i = -1;
        if (lp) { auto p = page_of((void *)lp); if (p) i = page_index(s, p.get()); }
        if (i < 0) i = (int)wp;
        return result(set_cur_sel(s, i, true));
    }
    case 0x0400 + 114: {   /* PSM_SETCURSELID */
        for (size_t k = 0; k < s->pages.size(); k++) if ((LPARAM)(ULONG_PTR)s->pages[k].pg->p()->pszTemplate == lp) return result(set_cur_sel(s, (int)k, true));
        return result(FALSE);
    }
    case 0x0400 + 102: {   /* PSM_REMOVEPAGE: index, or the page handle */
        int i = (int)wp;
        if (lp) { auto p = page_of((void *)lp); i = page_index(s, p.get()); }
        remove_page(s, i);
        return result(0);
    }
    case 0x0400 + 103: case 0x0400 + 119: {   /* PSM_ADDPAGE, PSM_INSERTPAGE (wParam index or page to insert after) */
        if (s->pages.size() >= MAX_PROP_PAGES) return result(FALSE);
        bool caller_hpsp = (page_of((void *)lp) != nullptr);
        tt::Box<std::shared_ptr<page>> pg_b;
        if (pg_b.p) *pg_b.p = resolve_page_handle((void *)lp, s->ansi);
        if (!pg_b.p || !*pg_b.p) return result(FALSE);
        page *pg = pg_b.p->get();
        int at = (int)s->pages.size();
        if (m == 0x0400 + 119) {
            if (wp < 0x10000) at = std::min((int)wp, (int)s->pages.size());
            else {
                int k = -1;
                { auto wp_pg = page_of((void *)wp); k = page_index(s, wp_pg.get()); }
                if (k < 0) { if (!caller_hpsp) destroy_page(pg); return result(FALSE); }
                at = k + 1;
            }
        }
        s->pages.insert(s->pages.begin() + at, sheet_page{ *pg_b.p, nullptr, true });
        if (s->active >= at) s->active++;
        add_tab(s, at);   /* the sheet is consistent before the page's creation runs program code */
        if ((pg->p()->dwFlags & 0x0400 /* PSP_PREMATURE */) && !create_page_window(s, at)) {
            int k = bare_slot(s, pg, at);   /* the failed slot, not a duplicate that has its window */
            /* k < 0: the program removed it meanwhile, which already destroyed it (pg may be a new page by now) */
            if (k >= 0) { s->pages[(size_t)k].own = false; remove_page(s, k); if (!caller_hpsp) destroy_page(pg); }
            return result(FALSE);
        }
        if (s->active < 0 && !s->pages.empty()) set_cur_sel(s, 0, false);
        return result(TRUE);
    }
    case 0x0400 + 104:   /* PSM_CHANGED */
        if (std::find(s->changed_pages.begin(), s->changed_pages.end(), (HWND)wp) == s->changed_pages.end()) s->changed_pages.push_back((HWND)wp);
        s->changed = true; enable(item(h, IDC_APPLY_BUTTON), true);
        return result(0);
    case 0x0400 + 109:   /* PSM_UNCHANGED */
        s->changed_pages.erase(std::remove(s->changed_pages.begin(), s->changed_pages.end(), (HWND)wp), s->changed_pages.end());
        if (s->changed_pages.empty()) { s->changed = false; enable(item(h, IDC_APPLY_BUTTON), false); }
        return result(0);
    case 0x0400 + 105: if (s->result != ID_PSREBOOTSYSTEM) s->result = ID_PSRESTARTWINDOWS; return result(0);   /* PSM_RESTARTWINDOWS */
    case 0x0400 + 106: s->result = ID_PSREBOOTSYSTEM; return result(0);   /* PSM_REBOOTSYSTEM */
    case 0x0400 + 107: {   /* PSM_CANCELTOCLOSE */
        enable(item(h, IDCANCEL_), false);
        set_text(item(h, IDOK_), u"Close");
        return result(0);
    }
    case 0x0400 + 108: {   /* PSM_QUERYSIBLINGS: every page until one answers */
        for (size_t i = 0; i < s->pages.size() && !s->dead; i++) if (HWND ph = s->pages[i].hwnd) { LRESULT r = send(ph, 0x040C /* PSM_QUERYSIBLINGS */, wp, lp); if (r) return result(r); }
        return result(0);
    }
    case 0x0400 + 110: return result(apply(s, 0));   /* PSM_APPLY */
    case 0x0400 + 111: case 0x0400 + 120: {   /* PSM_SETTITLEA/W: PSH_PROPTITLE in wParam */
        tt::Box<std::u16string> t;
        if (t.p) {
            *t.p = res_string(s->h.hInstance, (const void *)lp, m == 0x0400 + 111);
            if (wp & PSH_PROPTITLE) *t.p = u"Properties for " + *t.p;
            s->caption = *t.p; set_text(h, *t.p);
        }
        return result(0);
    }
    case 0x0400 + 112: wizard_buttons(s, (DWORD)lp); return result(0);   /* PSM_SETWIZBUTTONS */
    case 0x0400 + 113: press(s, (int)wp); return result(0);              /* PSM_PRESSBUTTON */
    case 0x0400 + 115: case 0x0400 + 121: {   /* PSM_SETFINISHTEXTA/W: Finish replaces Next, Back goes */
        s->finish_text = text_in((const void *)lp, m == 0x0400 + 115);
        HWND fin = item(h, IDC_FINISH_BUTTON);
        set_text(fin, s->finish_text);
        show(item(h, IDC_NEXT_BUTTON), false); show(item(h, IDC_BACK_BUTTON), false);
        show(fin, true); enable(fin, true);
        send(h, 0x0401, IDC_FINISH_BUTTON, 0);
        return result(0);
    }
    case 0x0400 + 116: return result((LRESULT)s->tab);   /* PSM_GETTABCONTROL */
    case 0x0400 + 117: {   /* PSM_ISDIALOGMESSAGE */
        MSG *msg = (MSG *)lp;
        if (!msg || !tt_mem_readable(msg, sizeof(*msg))) return result(FALSE);
        UI("user32", IsDialogMessageW, BOOL (WINAPI *)(HWND, MSG *));
        UI("user32", IsChild, BOOL (WINAPI *)(HWND, HWND));
        if (msg && msg->message == 0x0100 /* WM_KEYDOWN */ &&
            (msg->hwnd == h || IsChild_(h, msg->hwnd)) &&
            key_down(0x11 /* VK_CONTROL */) &&
            !(send(msg->hwnd, 0x0087 /* WM_GETDLGCODE */, 0, (LPARAM)msg) & 0x0004 /* DLGC_WANTMESSAGE */)) {
            int step = 0;
            if (msg->wParam == 0x09 /* VK_TAB */) step = key_down(0x10 /* VK_SHIFT */) ? -1 : 1;
            else if (msg->wParam == 0x22 /* VK_NEXT / PgDn */) step = 1;
            else if (msg->wParam == 0x21 /* VK_PRIOR / PgUp */) step = -1;
            if (step) {
                int n = (int)s->pages.size();
                if (n > 0) {
                    int base = s->active >= 0 ? s->active : 0;
                    int i = (base + step + n) % n;
                    set_cur_sel(s, i, true);
                }
                return result(TRUE);
            }
        }
        BOOL r = msg && IsDialogMessageW_(h, msg);
        if (!r && msg && live(s) && s->pages[(size_t)s->active].hwnd) r = IsDialogMessageW_(s->pages[(size_t)s->active].hwnd, msg);
        return result(r);
    }
    case 0x0400 + 118: return result(s->active_valid && s->active >= 0 ? (LRESULT)s->pages[(size_t)s->active].hwnd : 0);   /* PSM_GETCURRENTPAGEHWND */
    case 0x0400 + 125: case 0x0400 + 126: {   /* PSM_SETHEADERTITLEA/W */
        if ((int)wp < 0 || wp >= s->pages.size()) return result(0);
        s->pages[wp].pg->header_title = text_in((const void *)lp, m == 0x0400 + 125);
        update_header(s);
        return result(0);
    }
    case 0x0400 + 127: case 0x0400 + 128: {   /* PSM_SETHEADERSUBTITLEA/W */
        if ((int)wp < 0 || wp >= s->pages.size()) return result(0);
        s->pages[wp].pg->header_sub = text_in((const void *)lp, m == 0x0400 + 127);
        update_header(s);
        return result(0);
    }
    case 0x0400 + 129: return result(hwnd_index(s, (HWND)wp));   /* PSM_HWNDTOINDEX */
    case 0x0400 + 130: return result((int)wp >= 0 && wp < s->pages.size() ? (LRESULT)s->pages[wp].hwnd : 0);   /* PSM_INDEXTOHWND */
    case 0x0400 + 131: { auto p = page_of((void *)lp); return result(page_index(s, p.get())); }   /* PSM_PAGETOINDEX */
    case 0x0400 + 132: return result((int)wp >= 0 && wp < s->pages.size() ? (LRESULT)s->pages[wp].pg.get() : 0);   /* PSM_INDEXTOPAGE */
    case 0x0400 + 133: {   /* PSM_IDTOINDEX */
        for (size_t k = 0; k < s->pages.size(); k++) if ((LPARAM)(ULONG_PTR)s->pages[k].pg->p()->pszTemplate == lp) return result((LRESULT)k);
        return result(-1);
    }
    case 0x0400 + 134: return result((int)wp >= 0 && wp < s->pages.size() ? (LRESULT)(ULONG_PTR)s->pages[wp].pg->p()->pszTemplate : 0);   /* PSM_INDEXTOID */
    case 0x0400 + 135: return result(s->modeless && !s->active_valid ? s->result : -1);   /* PSM_GETRESULT */
    case 0x0400 + 136: layout(s); return result(TRUE);   /* PSM_RECALCPAGESIZES */
    case 0x0400 + 137: set_text_in(item(h, IDC_NEXT_BUTTON), (const void *)lp, false); return result(0);   /* PSM_SETNEXTTEXTW */
    case 0x0400 + 138: {   /* PSM_SHOWWIZBUTTONS: wParam the buttons to show (of lParam's) */
        static const struct { DWORD f; int id; } map[] = { { PSWIZB_BACK, IDC_BACK_BUTTON }, { PSWIZB_NEXT, IDC_NEXT_BUTTON }, { PSWIZB_FINISH, IDC_FINISH_BUTTON }, { PSWIZB_CANCEL, IDCANCEL_ } };
        for (auto &e : map) if (lp & e.f) show(item(h, e.id), (wp & e.f) != 0);
        return result(0);
    }
    case 0x0400 + 139: {   /* PSM_ENABLEWIZBUTTONS */
        static const struct { DWORD f; int id; } map[] = { { PSWIZB_BACK, IDC_BACK_BUTTON }, { PSWIZB_NEXT, IDC_NEXT_BUTTON }, { PSWIZB_FINISH, IDC_FINISH_BUTTON }, { PSWIZB_CANCEL, IDCANCEL_ } };
        for (auto &e : map) if (lp & e.f) enable(item(h, e.id), (wp & e.f) != 0);
        return result(0);
    }
    case 0x0400 + 140: {   /* PSM_SETBUTTONTEXTW */
        static const int ids[] = { IDC_BACK_BUTTON, IDC_NEXT_BUTTON, IDC_FINISH_BUTTON, IDOK_, IDC_APPLY_BUTTON, IDCANCEL_, IDHELP_ };
        if (wp < 7) set_text_in(item(h, ids[wp]), (const void *)lp, false);
        return result(0);
    }
    }
    return FALSE;
}
/* program code run from any message may destroy a modeless sheet (WM_NCDESTROY): its frames keep s alive */
INT_PTR WINAPI sheet_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    sheet *s = nullptr;
    if (m == 0x0110 /* WM_INITDIALOG */) {
        if (sheet_of(h)) return FALSE;   /* ignore duplicate/spoofed WM_INITDIALOG */
        sheet *cand = (sheet *)lp;
        if (!cand || !claim_pending_sheet(cand)) return FALSE;
        s = cand;
    } else {
        s = sheet_of(h);
    }
    if (!s) return sheet_msg(nullptr, h, m, wp, lp);
    drain_retired_sheets();
    drain_retired_full_sheets();
    tt::UnwindUndo u_busy(nullptr, undo_sheet_busy, /*at_end=*/true);
    {
        tt::SysvScopedLock l(g_sheet_busy_lock);
        s->busy++;
        u_busy.held(s);
    }
    INT_PTR r = sheet_msg(s, h, m, wp, lp);
    bool gone = false;
    {
        tt::SysvScopedLock l(g_sheet_busy_lock);
        gone = !--s->busy && s->dead && s->modeless;
        u_busy.end();
    }
    if (gone) delete s;
    return r;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("comctl32", dlgproc_sheet, (void *)sheet_proc, (void *)ext_page_proc)

/* the sheet's dialog template: buttons (and a tab control) placed by layout() */
struct tmpl {
    std::vector<WORD> w;
    void dword(DWORD d) { w.push_back((WORD)(d & 0xFFFF)); w.push_back((WORD)(d >> 16)); }
    void str(const char16_t *s) { while (*s) w.push_back(*s++); w.push_back(0); }
    void align() { if (w.size() & 1) w.push_back(0); }
    void control(DWORD style, int id, const char16_t *cls, WORD cls_atom, const char16_t *text)
    {
        align();
        dword(style | 0x40000000 | 0x10000000); dword(0);
        w.push_back(0); w.push_back(0); w.push_back(10); w.push_back(10); w.push_back((WORD)id);
        if (cls) str(cls); else { w.push_back(0xFFFF); w.push_back(cls_atom); }
        str(text);
        w.push_back(0);
    }
};
INT_PTR property_sheet(const PROPSHEETHEADER_ *hdr, bool ansi)
{
    drain_retired_sheets();
    drain_retired_full_sheets();
    static bool cctl_loaded;
    if (!__atomic_load_n(&cctl_loaded, __ATOMIC_ACQUIRE) && tt_load_library("comctl32.dll", nullptr))
        __atomic_store_n(&cctl_loaded, true, __ATOMIC_RELEASE);
    if (!hdr || !tt_mem_readable(hdr, sizeof(DWORD))) return -1;
    DWORD hsz = 0;
    memcpy(&hsz, hdr, sizeof hsz);
    if (hsz < offsetof(PROPSHEETHEADER_, hbmWatermark) || !tt_mem_readable(hdr, hsz)) return -1;
    PROPSHEETHEADER_ snap = {};
    memcpy(&snap, hdr, std::min<size_t>(hsz, sizeof snap));
    snap.dwSize = hsz;   /* pinned snapshot: never re-read guest hdr */
    if (snap.nPages > MAX_PROP_PAGES) return -1;
    if ((snap.dwFlags & PSH_USECALLBACK) && snap.pfnCallback && !tt_code_callable(snap.pfnCallback)) return -1;
    UI("comctl32", InitCommonControls, void (WINAPI *)(void));
    InitCommonControls_();
    sheet *s = new (std::nothrow) sheet();
    if (!s) return -1;
    s->busy = 1;   /* destroyed during creation/show/loop: freed here, not in WM_NCDESTROY */
    tt::UnwindUndo u_sheet(s, undo_propsheet_busy, /*at_end=*/true);
    s->h = snap;
    s->ansi = ansi; s->flags = snap.dwFlags; s->parent = snap.hwndParent;
    s->wizard = s->flags & (PSH_WIZARD | PSH_WIZARD97 | PSH_WIZARD97_OLD | PSH_AEROWIZARD | PSH_WIZARD_LITE);
    s->wizard97 = s->flags & (PSH_WIZARD97 | PSH_WIZARD97_OLD | PSH_AEROWIZARD);
    s->modeless = s->flags & PSH_MODELESS;
    if (s->wizard97 && (s->flags & PSH_HEADER) && hsz >= offsetof(PROPSHEETHEADER_, hbmHeader) + sizeof(snap.hbmHeader)) {
        if (s->flags & PSH_USEHBMHEADER) s->header_bmp = snap.hbmHeader;
        else s->header_bmp = load_sheet_bmp(snap.hInstance, snap.hbmHeader, ansi);
    }
    if (s->wizard97 && (s->flags & PSH_WATERMARK) && hsz >= offsetof(PROPSHEETHEADER_, hbmWatermark) + sizeof(snap.hbmWatermark)) {
        if (s->flags & PSH_USEHBMWATERMARK) s->watermark = snap.hbmWatermark;
        else s->watermark = load_sheet_bmp(snap.hInstance, snap.hbmWatermark, ansi);
    }
    if (s->flags & PSH_USEHICON) {
        s->icon = snap.hIcon;
    } else if ((s->flags & PSH_USEICONID) && snap.hIcon) {
        if (ansi && (ULONG_PTR)snap.hIcon >= 0x10000) {
            UI("user32", LoadImageA, HANDLE (WINAPI *)(HINSTANCE, const char *, UINT, int, int, UINT));
            if (LoadImageA_) s->icon = LoadImageA_(snap.hInstance, (const char *)snap.hIcon, 1 /* IMAGE_ICON */, 0, 0, 0x40 /* LR_DEFAULTSIZE */);
        } else {
            UI("user32", LoadImageW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *, UINT, int, int, UINT));
            if (LoadImageW_) s->icon = LoadImageW_(snap.hInstance, (const WCHAR *)snap.hIcon, 1 /* IMAGE_ICON */, 0, 0, 0x40 /* LR_DEFAULTSIZE */);
        }
    }
    /* pages */
    if (s->flags & PSH_PROPSHEETPAGE) {
        const BYTE *p = (const BYTE *)snap.ppsp;
        for (UINT i = 0; p && i < snap.nPages; i++) {
            if (!tt_mem_readable(p, sizeof(DWORD))) break;
            DWORD sz = 0; memcpy(&sz, p, sizeof sz);
            if (sz < PSP_V1_SIZE_) break;
            const PROPSHEETPAGE_ *psp = (const PROPSHEETPAGE_ *)p;
            auto pg = create_page(psp, ansi);
            if (pg) s->pages.push_back(sheet_page{ std::move(pg), nullptr, true });
            if ((uintptr_t)p > UINTPTR_MAX - sz) break;
            p += sz;
        }
    } else {
        void *const *ph = (void *const *)snap.ppsp;
        for (UINT i = 0; ph && i < snap.nPages; i++) {
            if (!tt_mem_readable(ph + i, sizeof(void *))) break;
            auto pg = resolve_page_handle(ph[i], ansi);
            if (pg) s->pages.push_back(sheet_page{ std::move(pg), nullptr, true });
        }
    }
    if (s->flags & PSH_USEPSTARTPAGE) {
        std::u16string want = res_string(snap.hInstance, snap.nStartPage, ansi);
        for (size_t i = 0; i < s->pages.size(); i++) { if (s->pages[i].pg->title == want) s->start = (int)i; }
    } else s->start = (int)(UINT_PTR)snap.nStartPage;
    if (s->start < 0 || s->start >= (int)s->pages.size()) s->start = 0;
    s->caption = res_string(snap.hInstance, snap.pszCaption, ansi);
    if ((s->flags & PSH_PROPTITLE) && !s->wizard) s->caption = u"Properties for " + s->caption;
    UI("kernel32", GetProcessHeap, HANDLE (WINAPI *)(void));
    UI("kernel32", HeapAlloc, void *(WINAPI *)(HANDLE, DWORD, SIZE_T));
    UI("kernel32", HeapFree, BOOL (WINAPI *)(HANDLE, DWORD, void *));
    HANDLE heap = GetProcessHeap_ ? GetProcessHeap_() : nullptr;
    void *tmpl_buf = nullptr;
    {
        /* the template: inherit the first page's DS_SETFONT (or omit DS_SETFONT if no page sets one) */
        page_font sf;
        bool sheet_has_font = false;
        if (s->pages.empty()) {
            sheet_has_font = true; sf.point = 8; sf.face = u"MS Shell Dlg";
        } else {
            for (sheet_page &sp : s->pages) {
                size_t lim = MAX_TEMPLATE_BYTES_;
                const BYTE *tp = page_template(sp.pg.get(), &lim);
                if (tp && template_font(tp, lim, &sf)) { sheet_has_font = true; break; }
            }
        }
        tmpl t;
        DWORD style = 0x80000000 /* WS_POPUP */ | 0x00C00000 /* WS_CAPTION */ | 0x00080000 /* WS_SYSMENU */ | 0x80 /* DS_MODALFRAME */
                    | (sheet_has_font ? 0x40u /* DS_SETFONT */ : 0u)
                    | 0x4 /* DS_3DLOOK */ | ((s->flags & PSH_NOCONTEXTHELP) || s->wizard ? 0 : 0x2000 /* DS_CONTEXTHELP */);
        t.dword(style); t.dword(0x10000 /* WS_EX_CONTROLPARENT */);
        WORD ncontrols = s->wizard ? 6 : 5;
        t.w.push_back(ncontrols); t.w.push_back(0); t.w.push_back(0); t.w.push_back(200); t.w.push_back(150);
        t.w.push_back(0); t.w.push_back(0xFFFF); t.w.push_back(0x8002); t.w.push_back(0);   /* no menu, WC_DIALOG atom (#32770), empty title */
        if (sheet_has_font) { t.w.push_back(sf.point); t.str(sf.face.c_str()); }
        if (s->wizard) {
            t.control(0x10 /* SS_ETCHEDHORZ */, IDC_SUNKEN_LINE, nullptr, 0x0082, u"");
            t.control(0x00010000 | 0x00020000 /* WS_TABSTOP | WS_GROUP */, IDC_BACK_BUTTON, nullptr, 0x0080, u"< &Back");
            t.control(0x00010000 | 1 /* BS_DEFPUSHBUTTON */, IDC_NEXT_BUTTON, nullptr, 0x0080, u"&Next >");
            t.control(0x00010000, IDC_FINISH_BUTTON, nullptr, 0x0080, u"Finish");
            t.control(0x00010000, IDCANCEL_, nullptr, 0x0080, u"Cancel");
            t.control(0x00010000, IDHELP_, nullptr, 0x0080, u"&Help");
        } else {
            t.control(0x00010000 | 0x00020000 | 0x04000000 /* WS_CLIPSIBLINGS */ | 0x200 /* TCS_MULTILINE */, IDC_TABCONTROL, u"SysTabControl32", 0, u"");
            t.control(0x00010000 | 0x00020000 | 1, IDOK_, nullptr, 0x0080, u"OK");
            t.control(0x00010000, IDCANCEL_, nullptr, 0x0080, u"Cancel");
            t.control(0x00010000, IDC_APPLY_BUTTON, nullptr, 0x0080, u"&Apply");
            t.control(0x00010000, IDHELP_, nullptr, 0x0080, u"Help");
        }
        size_t tmpl_bytes = t.w.size() * sizeof(WORD);
        tmpl_buf = (heap && HeapAlloc_) ? HeapAlloc_(heap, 0x8 /* HEAP_ZERO_MEMORY */, std::max<size_t>(tmpl_bytes * 2, 1024)) : nullptr;
        if (tmpl_buf) memcpy(tmpl_buf, t.w.data(), tmpl_bytes);
    }
    if (!tmpl_buf) {
        bool gone = false;
        { tt::SysvScopedLock l(g_sheet_busy_lock); u_sheet.end(); gone = !--s->busy; }
        if (gone) cleanup_dead_sheet(s);
        return -1;
    }
    tt::UnwindUndo u_tmpl(tmpl_buf, undo_free_tmpl);
    const void *tmpl_ptr = tmpl_buf;
    if ((s->flags & PSH_USECALLBACK) && snap.pfnCallback) call_sheet_cb(snap.pfnCallback, nullptr, PSCB_PRECREATE, (LPARAM)tmpl_ptr);
    UI("user32", GetDesktopWindow, HWND (WINAPI *)(void));
    HWND owner = (!s->modeless && s->parent && s->parent != GetDesktopWindow_() && enabled(s->parent)) ? s->parent : nullptr;
    tt::UnwindUndo u_owner((void *)owner, undo_enable_owner);
    if (owner) enable(owner, false);
    UI("user32", CreateDialogIndirectParamW, HWND (WINAPI *)(HINSTANCE, const void *, HWND, DLGPROC_, LPARAM));
    bool pend_ok = false;
    {
        tt::SysvScopedLock l(g_pending_sheets_lock);
        if (tt::try_vec_grow(g_pending_sheets, g_pending_sheets.size() + 1u)) {
            g_pending_sheets.push_back(s);
            pend_ok = true;
        }
    }
    if (!pend_ok) {
        u_owner.end();
        if (owner) enable(owner, true);
        u_tmpl.end();
        if (tmpl_buf && heap && HeapFree_) HeapFree_(heap, 0, tmpl_buf);
        bool gone = false;
        { tt::SysvScopedLock l(g_sheet_busy_lock); u_sheet.end(); gone = !--s->busy; }
        if (gone) cleanup_dead_sheet(s);
        return -1;
    }
    HWND h = CreateDialogIndirectParamW_(snap.hInstance, tmpl_ptr, s->parent, sheet_proc, (LPARAM)s);
    unpending_sheet(s);
    u_tmpl.end();
    if (tmpl_buf && heap && HeapFree_) HeapFree_(heap, 0, tmpl_buf);
    if (!h || s->dead) {
        u_owner.end();
        if (owner) enable(owner, true);
        bool gone = false;
        { tt::SysvScopedLock l(g_sheet_busy_lock); u_sheet.end(); gone = !--s->busy; }
        if (gone) cleanup_dead_sheet(s);
        return -1;
    }
    if (!s->modeless && s->ended) {
        UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
        INT_PTR ret = s->result;
        u_owner.end();
        if (owner) enable(owner, true);
        DestroyWindow_(h);
        bool gone = false;
        {
            tt::SysvScopedLock l(g_sheet_busy_lock);
            u_sheet.end();
            gone = !--s->busy;
            if (!gone) s->modeless = true;
        }
        if (gone) delete s;
        return ret;
    }
    /* WM_SHOWWINDOW runs program code that may destroy a modeless sheet: it is freed here, not in sheet_proc */
    show(h, true);
    s->shown = true;
    if (!s->dead) update_window(h);
    if (live(s) && s->pages[(size_t)s->active].hwnd) query_initial_focus(s, s->pages[(size_t)s->active].hwnd);
    if (s->modeless) {
        u_owner.end();
        bool gone = false;
        {
            tt::SysvScopedLock l(g_sheet_busy_lock);
            u_sheet.end();
            gone = !--s->busy && s->dead;
        }
        if (gone) delete s;
        return (INT_PTR)h;
    }
    /* modal: the owner was disabled before WM_INITDIALOG and is re-enabled on exit */
    UI("user32", GetMessageW, BOOL (WINAPI *)(MSG *, HWND, UINT, UINT));
    UI("user32", PostQuitMessage, void (WINAPI *)(int));
    UI("user32", DestroyWindow, BOOL (WINAPI *)(HWND));
    tt::GuestScratch<MSG> msg;
    if (!msg) {
        u_owner.end();
        if (owner) enable(owner, true);
        DestroyWindow_(h);
        bool gone = false;
        {
            tt::SysvScopedLock l(g_sheet_busy_lock);
            u_sheet.end();
            gone = !--s->busy;
            if (!gone) s->modeless = true;
        }
        if (gone) delete s;
        return -1;
    }
    tt::UnwindUndo u_msg(msg.heap ? msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    BOOL r = TRUE;
    while (win_alive(h) && !s->ended && (r = GetMessageW_(msg.get(), nullptr, 0, 0)) > 0) {
        if (!send(h, 0x0400 + 117 /* PSM_ISDIALOGMESSAGE */, 0, (LPARAM)msg.get())) { translate(msg.get()); dispatch(msg.get()); }
    }
    if (r == 0) PostQuitMessage_((int)msg->wParam);
    u_msg.end();
    INT_PTR ret = r < 0 ? -1 : s->result;
    u_owner.end();
    if (owner) enable(owner, true);
    DestroyWindow_(h);
    bool gone = false;
    {
        tt::SysvScopedLock l(g_sheet_busy_lock);
        u_sheet.end();
        gone = !--s->busy;
        if (!gone) s->modeless = true;
    }
    if (gone) delete s;
    return ret;
}

}   // namespace

static WINAPI void *tt_CreatePropertySheetPageW(const void *psp) { drain_retired_full_sheets(); auto pg = create_page((const PROPSHEETPAGE_ *)psp, false); return pg ? pg.get() : nullptr; }
static WINAPI void *tt_CreatePropertySheetPageA(const void *psp) { drain_retired_full_sheets(); auto pg = create_page((const PROPSHEETPAGE_ *)psp, true); return pg ? pg.get() : nullptr; }
static WINAPI BOOL tt_DestroyPropertySheetPage(void *h)
{
    if (!h) { drain_retired_full_sheets(); return FALSE; }
    BOOL r = destroy_page((page *)h) ? TRUE : FALSE;
    drain_retired_full_sheets();
    return r;
}
static WINAPI INT_PTR tt_PropertySheetW(const void *h) { return property_sheet((const PROPSHEETHEADER_ *)h, false); }
static WINAPI INT_PTR tt_PropertySheetA(const void *h) { return property_sheet((const PROPSHEETHEADER_ *)h, true); }

TT_EXPORTS("comctl32", comctl32_propsheet,
    TT_X(CreatePropertySheetPageW), TT_X(CreatePropertySheetPageA), { "CreatePropertySheetPage", (void *)tt_CreatePropertySheetPageA },
    TT_X(DestroyPropertySheetPage), TT_X(PropertySheetW), TT_X(PropertySheetA), { "PropertySheet", (void *)tt_PropertySheetA })
