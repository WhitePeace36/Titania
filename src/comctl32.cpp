/*
 * comctl32: common control registration, window subclassing (SetWindowSubclass family), image
 * lists, TrackMouseEvent, icon loading helpers and task dialogs.
 *
 * Common controls are registered as window classes so CreateWindow on them succeeds. Real
 * controls, one file each: list view and header (listview.cpp), tree view (treeview.cpp), progress
 * bar, status bar, trackbar, up-down, hot key and tooltips; the others act like plain windows for
 * now. Image lists keep their images (icons and bitmap strips) and answer every query;
 * drawing them goes through DrawIconEx/BitBlt. Task dialogs are shown as message boxes.
 */
#include "titania.h"
#include <string>
#include <vector>
#include <unordered_map>

typedef DWORD COLORREF;
typedef LRESULT (WINAPI *WNDPROC_)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (WINAPI *SUBCLASSPROC_)(HWND, UINT, WPARAM, LPARAM, UINT_PTR, DWORD_PTR);

namespace {
template <class F> F u32(const char *name) { return (F)tt_builtin_lookup("user32", name); }
template <class F> F g32(const char *name) { return (F)tt_builtin_lookup("gdi32", name); }
}

/* ================================================================== registration */

static pthread_once_t classes_once = PTHREAD_ONCE_INIT;
static void register_classes(void)
{
    typedef LRESULT (WINAPI *dwp_t)(HWND, UINT, WPARAM, LPARAM);
    struct WNDCLASSW_ { UINT style; WNDPROC_ proc; int cbClsExtra, cbWndExtra; HINSTANCE inst; HANDLE icon, cursor, brush; const WCHAR *menu, *name; };
    typedef WORD (WINAPI *rc_t)(const WNDCLASSW_ *);
    static rc_t rc = u32<rc_t>("RegisterClassW");
    dwp_t dwp = u32<dwp_t>("DefWindowProcW");
    if (!rc || !dwp) return;
    static const char *const names[] = { "SysListView32", "SysTreeView32", "SysTabControl32", "msctls_statusbar32", "ToolbarWindow32",
        "tooltips_class32", "msctls_trackbar32", "msctls_updown32", "msctls_progress32", "ReBarWindow32", "SysHeader32", "SysLink",
        "ComboBoxEx32", "SysDateTimePick32", "SysMonthCal32", "SysIPAddress32", "SysPager", "SysAnimate32", "msctls_hotkey32", "NativeFontCtl" };
    /* the controls Titania implements (one source file each) */
    extern WNDPROC_ tt_listview_proc(void), tt_header_proc(void), tt_treeview_proc(void), tt_progress_proc(void), tt_status_proc(void),
        tt_trackbar_proc(void), tt_updown_proc(void), tt_hotkey_proc(void), tt_tooltip_proc(void);
    static const struct { const char *name; WNDPROC_ (*proc)(void); } procs[] = {
        { "SysListView32", tt_listview_proc }, { "SysHeader32", tt_header_proc }, { "SysTreeView32", tt_treeview_proc },
        { "msctls_progress32", tt_progress_proc }, { "msctls_statusbar32", tt_status_proc }, { "msctls_trackbar32", tt_trackbar_proc },
        { "msctls_updown32", tt_updown_proc }, { "msctls_hotkey32", tt_hotkey_proc }, { "tooltips_class32", tt_tooltip_proc },
    };
    for (const char *n : names) {
        WCHAR *w = tt_u2w(n, -1);
        WNDCLASSW_ wc = {};
        wc.style = 0x4008 /* CS_GLOBALCLASS | CS_DBLCLKS */; wc.proc = (WNDPROC_)dwp; wc.cbWndExtra = sizeof(void *); wc.name = w;
        for (const auto &p : procs) if (!strcmp(n, p.name)) wc.proc = p.proc();
        if (wc.proc != (WNDPROC_)dwp) wc.cursor = u32<HANDLE (WINAPI *)(HINSTANCE, const WCHAR *)>("LoadCursorW")(nullptr, (const WCHAR *)(ULONG_PTR)32512 /* IDC_ARROW */);
        rc(&wc);
        free(w);
    }
}
static WINAPI void tt_InitCommonControls(void) { pthread_once(&classes_once, register_classes); }
static WINAPI BOOL tt_InitCommonControlsEx(const DWORD *icc) { if (icc && icc[0] < 8) return FALSE; pthread_once(&classes_once, register_classes); return TRUE; }
static WINAPI void tt_InitMUILanguage(WORD lang) { (void)lang; }

/* ================================================================== subclassing */

namespace {
struct subclass { SUBCLASSPROC_ proc; UINT_PTR id; DWORD_PTR ref; };
struct subclass_chain { WNDPROC_ original; std::vector<subclass> procs; };   /* procs.back() runs first */
pthread_mutex_t sub_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HWND, subclass_chain> *chains;
/* DefSubclassProc continues from the subclass currently running on this thread */
struct active { HWND hwnd; int level; };
thread_local std::vector<active> running;

LRESULT call_level(HWND h, int level, UINT msg, WPARAM w, LPARAM l)
{
    typedef LRESULT (WINAPI *cwp_t)(WNDPROC_, HWND, UINT, WPARAM, LPARAM);
    static cwp_t cwp = u32<cwp_t>("CallWindowProcW");
    subclass s; WNDPROC_ original;
    {
        /* the lock only covers the lookup: the procedures may send this window more messages */
        tt::ScopedLock lk(sub_lock);
        if (!chains) return 0;
        auto it = chains->find(h);
        if (it == chains->end()) return 0;
        original = it->second.original;
        if (level >= (int)it->second.procs.size()) level = (int)it->second.procs.size() - 1;
        if (level >= 0) s = it->second.procs[(size_t)level];
    }
    if (level < 0) return cwp(original, h, msg, w, l);
    running.push_back({ h, level });
    LRESULT r = s.proc(h, msg, w, l, s.id, s.ref);
    running.pop_back();
    return r;
}
}
static void remove_all(HWND h);
static WINAPI LRESULT subclass_wndproc(HWND h, UINT msg, WPARAM w, LPARAM l)
{
    int top;
    { tt::ScopedLock lk(sub_lock); auto it = chains->find(h); top = it == chains->end() ? -1 : (int)it->second.procs.size() - 1; }
    LRESULT r = call_level(h, top, msg, w, l);
    if (msg == 0x0082 /* WM_NCDESTROY */) remove_all(h);
    return r;
}
static void install(HWND h)
{
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    static swl_t swl = u32<swl_t>("SetWindowLongPtrW");
    subclass_chain &c = (*chains)[h];
    c.original = (WNDPROC_)swl(h, -4 /* GWLP_WNDPROC */, (LONG_PTR)subclass_wndproc);
}
static void remove_all(HWND h)
{
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    static swl_t swl = u32<swl_t>("SetWindowLongPtrW");
    WNDPROC_ orig = NULL;
    { tt::ScopedLock lk(sub_lock); auto it = chains->find(h); if (it == chains->end()) return; orig = it->second.original; chains->erase(it); }
    swl(h, -4, (LONG_PTR)orig);
}
static WINAPI BOOL tt_SetWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id, DWORD_PTR ref)
{
    if (!h || !proc) return FALSE;
    bool fresh;
    {
        tt::ScopedLock lk(sub_lock);
        if (!chains) chains = new std::unordered_map<HWND, subclass_chain>();
        auto it = chains->find(h);
        fresh = it == chains->end();
        if (!fresh) {
            for (subclass &s : it->second.procs) if (s.proc == proc && s.id == id) { s.ref = ref; return TRUE; }   /* update the data */
            it->second.procs.push_back({ proc, id, ref });
            return TRUE;
        }
    }
    install(h);
    tt::ScopedLock lk(sub_lock);
    (*chains)[h].procs.push_back({ proc, id, ref });
    return TRUE;
}
static WINAPI BOOL tt_GetWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id, DWORD_PTR *ref)
{
    tt::ScopedLock lk(sub_lock);
    auto it = chains ? chains->find(h) : decltype(chains->end())();
    if (!chains || it == chains->end()) return FALSE;
    for (subclass &s : it->second.procs) if (s.proc == proc && s.id == id) { if (ref) *ref = s.ref; return TRUE; }
    return FALSE;
}
static WINAPI BOOL tt_RemoveWindowSubclass(HWND h, SUBCLASSPROC_ proc, UINT_PTR id)
{
    bool empty = false, found = false;
    {
        tt::ScopedLock lk(sub_lock);
        if (!chains) return FALSE;
        auto it = chains->find(h);
        if (it == chains->end()) return FALSE;
        auto &v = it->second.procs;
        for (size_t i = 0; i < v.size(); i++) if (v[i].proc == proc && v[i].id == id) { v.erase(v.begin() + (long)i); found = true; break; }
        empty = v.empty();
    }
    if (empty) remove_all(h);
    return found;
}
static WINAPI LRESULT tt_DefSubclassProc(HWND h, UINT msg, WPARAM w, LPARAM l)
{
    int level = -1;
    for (auto it = running.rbegin(); it != running.rend(); ++it) if (it->hwnd == h) { level = it->level - 1; break; }
    return call_level(h, level, msg, w, l);
}

/* ================================================================== image lists */

namespace {
struct image { HANDLE icon; HANDLE bitmap; int index; };   /* an icon, or image `index` of a bitmap strip */
struct imagelist { uint32_t magic; int cx, cy; UINT flags; int grow; std::vector<image> images; COLORREF bk; };
constexpr uint32_t IL_MAGIC = 0x534C4D49;   /* "IMLS" */
imagelist *il(void *h) { imagelist *p = (imagelist *)h; return p && p->magic == IL_MAGIC ? p : NULL; }
}
static WINAPI void *tt_ImageList_Create(int cx, int cy, UINT flags, int initial, int grow)
{
    if (cx <= 0 || cy <= 0) return NULL;
    imagelist *p = new imagelist{ IL_MAGIC, cx, cy, flags, grow, {}, 0xFFFFFFFF };
    p->images.reserve((size_t)(initial > 0 ? initial : 4));
    return p;
}
static WINAPI BOOL tt_ImageList_Destroy(void *h)
{
    imagelist *p = il(h);
    if (!p) return FALSE;
    typedef BOOL (WINAPI *di_t)(HANDLE);
    static di_t di = u32<di_t>("DestroyIcon");
    for (image &i : p->images) if (i.icon) di(i.icon);
    p->magic = 0; delete p;
    return TRUE;
}
static WINAPI int tt_ImageList_GetImageCount(void *h) { imagelist *p = il(h); return p ? (int)p->images.size() : 0; }
static WINAPI BOOL tt_ImageList_SetImageCount(void *h, UINT n) { imagelist *p = il(h); if (!p) return FALSE; p->images.resize(n, image{ NULL, NULL, 0 }); return TRUE; }
/* a bitmap strip adds width / cx images */
static int add_bitmap(imagelist *p, HANDLE bmp)
{
    struct BITMAP_ { LONG type, width, height, widthBytes; WORD planes, bpp; void *bits; } b = {};
    typedef int (WINAPI *go_t)(HANDLE, int, void *);
    static go_t go = g32<go_t>("GetObjectW");
    if (!bmp || !go || !go(bmp, sizeof b, &b) || b.width <= 0) return -1;
    int first = (int)p->images.size(), n = b.width / p->cx;
    for (int i = 0; i < (n > 0 ? n : 1); i++) p->images.push_back({ NULL, bmp, i });
    return first;
}
static WINAPI int tt_ImageList_Add(void *h, HANDLE bmp, HANDLE mask) { (void)mask; imagelist *p = il(h); return p ? add_bitmap(p, bmp) : -1; }
static WINAPI int tt_ImageList_AddMasked(void *h, HANDLE bmp, COLORREF key) { (void)key; imagelist *p = il(h); return p ? add_bitmap(p, bmp) : -1; }
static WINAPI int tt_ImageList_ReplaceIcon(void *h, int i, HANDLE icon)
{
    imagelist *p = il(h);
    if (!p || !icon) return -1;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static ci_t ci = u32<ci_t>("CopyIcon");
    HANDLE copy = ci ? ci(icon) : icon;   /* the list owns a copy; the caller may destroy its icon */
    if (i < 0) { p->images.push_back({ copy, NULL, 0 }); return (int)p->images.size() - 1; }
    if ((size_t)i >= p->images.size()) return -1;
    p->images[(size_t)i] = { copy, NULL, 0 };
    return i;
}
static WINAPI BOOL tt_ImageList_Replace(void *h, int i, HANDLE bmp, HANDLE mask)
{
    (void)mask;
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    p->images[(size_t)i] = { NULL, bmp, 0 };
    return TRUE;
}
static WINAPI BOOL tt_ImageList_Remove(void *h, int i)
{
    imagelist *p = il(h);
    if (!p) return FALSE;
    if (i < 0) { p->images.clear(); return TRUE; }
    if ((size_t)i >= p->images.size()) return FALSE;
    p->images.erase(p->images.begin() + i);
    return TRUE;
}
static WINAPI HANDLE tt_ImageList_GetIcon(void *h, int i, UINT flags)
{
    (void)flags;
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size() || !p->images[(size_t)i].icon) return NULL;
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static ci_t ci = u32<ci_t>("CopyIcon");
    return ci ? ci(p->images[(size_t)i].icon) : NULL;   /* the caller destroys what it gets */
}
static WINAPI BOOL tt_ImageList_GetIconSize(void *h, int *cx, int *cy) { imagelist *p = il(h); if (!p || !cx || !cy) return FALSE; *cx = p->cx; *cy = p->cy; return TRUE; }
static WINAPI BOOL tt_ImageList_SetIconSize(void *h, int cx, int cy) { imagelist *p = il(h); if (!p || cx <= 0 || cy <= 0) return FALSE; p->cx = cx; p->cy = cy; p->images.clear(); return TRUE; }
struct IMAGEINFO_ { HANDLE hbmImage, hbmMask; int Unused1, Unused2; LONG left, top, right, bottom; };
static WINAPI BOOL tt_ImageList_GetImageInfo(void *h, int i, IMAGEINFO_ *info)
{
    imagelist *p = il(h);
    if (!p || !info || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    memset(info, 0, sizeof *info);
    const image &im = p->images[(size_t)i];
    info->hbmImage = im.bitmap;
    info->left = im.index * p->cx; info->right = info->left + p->cx; info->bottom = p->cy;
    return TRUE;
}
static WINAPI COLORREF tt_ImageList_SetBkColor(void *h, COLORREF c) { imagelist *p = il(h); if (!p) return 0xFFFFFFFF; COLORREF o = p->bk; p->bk = c; return o; }
static WINAPI COLORREF tt_ImageList_GetBkColor(void *h) { imagelist *p = il(h); return p ? p->bk : 0xFFFFFFFF; }
static WINAPI BOOL tt_ImageList_Draw(void *h, int i, HDC dc, int x, int y, UINT style)
{
    (void)style;
    imagelist *p = il(h);
    if (!p || i < 0 || (size_t)i >= p->images.size()) return FALSE;
    const image &im = p->images[(size_t)i];
    if (im.icon) {
        typedef BOOL (WINAPI *die_t)(HDC, int, int, HANDLE, int, int, UINT, HANDLE, UINT);
        static die_t die = u32<die_t>("DrawIconEx");
        return die ? die(dc, x, y, im.icon, p->cx, p->cy, 0, NULL, 3 /* DI_NORMAL */) : TRUE;
    }
    typedef HDC (WINAPI *ccdc_t)(HDC); typedef HANDLE (WINAPI *so_t)(HDC, HANDLE); typedef BOOL (WINAPI *bb_t)(HDC, int, int, int, int, HDC, int, int, DWORD); typedef BOOL (WINAPI *dd_t)(HDC);
    static ccdc_t ccdc = g32<ccdc_t>("CreateCompatibleDC"); static so_t so = g32<so_t>("SelectObject"); static bb_t bb = g32<bb_t>("BitBlt"); static dd_t dd = g32<dd_t>("DeleteDC");
    if (!ccdc || !so || !bb || !im.bitmap) return TRUE;
    HDC src = ccdc(dc);
    HANDLE old = so(src, im.bitmap);
    bb(dc, x, y, p->cx, p->cy, src, im.index * p->cx, 0, 0x00CC0020 /* SRCCOPY */);
    so(src, old);
    if (dd) dd(src);
    return TRUE;
}
static WINAPI BOOL tt_ImageList_DrawEx(void *h, int i, HDC dc, int x, int y, int dx, int dy, COLORREF bk, COLORREF fg, UINT style)
{ (void)dx; (void)dy; (void)bk; (void)fg; return tt_ImageList_Draw(h, i, dc, x, y, style); }
static WINAPI void *tt_ImageList_Duplicate(void *h)
{
    imagelist *p = il(h);
    if (!p) return NULL;
    imagelist *c = new imagelist(*p);
    typedef HANDLE (WINAPI *ci_t)(HANDLE);
    static ci_t ci = u32<ci_t>("CopyIcon");
    for (image &im : c->images) if (im.icon && ci) im.icon = ci(im.icon);
    return c;
}
/* dragging shows nothing yet; the state calls succeed */
static WINAPI BOOL tt_ImageList_BeginDrag(void *h, int i, int x, int y) { (void)x; (void)y; return il(h) && i >= 0; }
static WINAPI BOOL tt_ImageList_DragEnter(HWND w, int x, int y) { (void)w; (void)x; (void)y; return TRUE; }
static WINAPI BOOL tt_ImageList_DragMove(int x, int y) { (void)x; (void)y; return TRUE; }
static WINAPI BOOL tt_ImageList_DragLeave(HWND w) { (void)w; return TRUE; }
static WINAPI BOOL tt_ImageList_DragShowNolock(BOOL show) { (void)show; return TRUE; }
static WINAPI void tt_ImageList_EndDrag(void) {}

/* ================================================================== misc */

static WINAPI BOOL tt__TrackMouseEvent(void *tme)
{
    typedef BOOL (WINAPI *tme_t)(void *);
    static tme_t t = u32<tme_t>("TrackMouseEvent");
    return t ? t(tme) : FALSE;
}
/* LoadIconMetric (#380): LIM_SMALL 0 / LIM_LARGE 1; LoadIconWithScaleDown (#381) */
static WINAPI LONG tt_LoadIconWithScaleDown(HINSTANCE inst, const WCHAR *name, int cx, int cy, HANDLE *icon)
{
    if (!icon) return (LONG)0x80004003;
    typedef HANDLE (WINAPI *li_t)(HINSTANCE, const WCHAR *, UINT, int, int, UINT);
    static li_t li = u32<li_t>("LoadImageW");
    *icon = li ? li(inst, name, 1 /* IMAGE_ICON */, cx, cy, 0) : NULL;
    return *icon ? 0 : (LONG)0x80070714;   /* HRESULT_FROM_WIN32(ERROR_RESOURCE_TYPE_NOT_FOUND) */
}
static WINAPI LONG tt_LoadIconMetric(HINSTANCE inst, const WCHAR *name, int metric, HANDLE *icon)
{
    int s = metric == 0 ? 16 : 32;
    return tt_LoadIconWithScaleDown(inst, name, s, s, icon);
}

/* TASKDIALOGCONFIG (packed): shown as a message box with the matching buttons */
#pragma pack(push, 1)
struct TASKDIALOG_BUTTON_ { int id; const WCHAR *text; };
struct TASKDIALOGCONFIG_ {
    UINT cbSize; HWND parent; HINSTANCE inst; DWORD flags, common_buttons; const WCHAR *title; void *main_icon;
    const WCHAR *main_instruction, *content; UINT cButtons; const TASKDIALOG_BUTTON_ *buttons; int default_button;
};
#pragma pack(pop)
static int task_dialog(HWND parent, const WCHAR *title, const WCHAR *main, const WCHAR *content, DWORD common, UINT ncustom, const TASKDIALOG_BUTTON_ *custom, int *pressed)
{
    auto str = [](const WCHAR *s) { return (uintptr_t)s >> 16 ? std::u16string((const char16_t *)s) : std::u16string(); };   /* resource ids show as empty */
    std::u16string text = str(main);
    if (!str(content).empty()) text += (text.empty() ? u"" : u"\n\n") + str(content);
    for (UINT i = 0; custom && i < ncustom; i++) text += u"\n[" + str(custom[i].text) + u"]";
    UINT mb = 0;   /* MB_OK */
    if ((common & 2) && (common & 4)) mb = (common & 8) ? 3 /* MB_YESNOCANCEL */ : 4 /* MB_YESNO */;
    else if ((common & 0x10) && (common & 8)) mb = 5;   /* MB_RETRYCANCEL */
    else if ((common & 1) && (common & 8)) mb = 1;      /* MB_OKCANCEL */
    typedef int (WINAPI *mb_t)(HWND, const WCHAR *, const WCHAR *, UINT);
    static mb_t mbox = u32<mb_t>("MessageBoxW");
    std::u16string t = str(title);
    int r = mbox ? mbox(parent, (const WCHAR *)text.c_str(), (const WCHAR *)t.c_str(), mb) : 1;
    if (custom && ncustom && r == 1) r = custom[0].id;   /* OK stands for the first custom button */
    if (pressed) *pressed = r;
    return r;
}
static WINAPI LONG tt_TaskDialogIndirect(const TASKDIALOGCONFIG_ *c, int *button, int *radio, BOOL *verify)
{
    if (!c || c->cbSize < sizeof(TASKDIALOGCONFIG_)) return (LONG)0x80070057;
    if (radio) *radio = 0;
    if (verify) *verify = FALSE;
    task_dialog(c->parent, c->title, c->main_instruction, c->content, c->common_buttons ? c->common_buttons : 1, c->cButtons, c->buttons, button);
    return 0;
}
static WINAPI LONG tt_TaskDialog(HWND parent, HINSTANCE inst, const WCHAR *title, const WCHAR *main, const WCHAR *content, DWORD buttons, const WCHAR *icon, int *pressed)
{
    (void)inst; (void)icon;
    task_dialog(parent, title, main, content, buttons ? buttons : 1, 0, NULL, pressed);
    return 0;
}

TT_EXPORTS("comctl32", comctl32,
    TT_X(InitCommonControls), { "#17", (void *)tt_InitCommonControls }, TT_X(InitCommonControlsEx), TT_X(InitMUILanguage),
    TT_X(SetWindowSubclass), TT_X(GetWindowSubclass), TT_X(RemoveWindowSubclass), TT_X(DefSubclassProc),
    { "#410", (void *)tt_SetWindowSubclass }, { "#411", (void *)tt_GetWindowSubclass }, { "#412", (void *)tt_RemoveWindowSubclass }, { "#413", (void *)tt_DefSubclassProc },
    TT_X(ImageList_Create), TT_X(ImageList_Destroy), TT_X(ImageList_GetImageCount), TT_X(ImageList_SetImageCount), TT_X(ImageList_Add),
    TT_X(ImageList_AddMasked), TT_X(ImageList_ReplaceIcon), TT_X(ImageList_Replace), TT_X(ImageList_Remove), TT_X(ImageList_GetIcon),
    TT_X(ImageList_GetIconSize), TT_X(ImageList_SetIconSize), TT_X(ImageList_GetImageInfo), TT_X(ImageList_SetBkColor), TT_X(ImageList_GetBkColor),
    TT_X(ImageList_Draw), TT_X(ImageList_DrawEx), TT_X(ImageList_Duplicate), TT_X(ImageList_BeginDrag), TT_X(ImageList_DragEnter),
    TT_X(ImageList_DragMove), TT_X(ImageList_DragLeave), TT_X(ImageList_DragShowNolock), TT_X(ImageList_EndDrag),
    TT_X(_TrackMouseEvent), TT_X(LoadIconWithScaleDown), TT_X(LoadIconMetric), { "#380", (void *)tt_LoadIconMetric }, { "#381", (void *)tt_LoadIconWithScaleDown },
    TT_X(TaskDialogIndirect), TT_X(TaskDialog), { "#344", (void *)tt_TaskDialog }, { "#345", (void *)tt_TaskDialogIndirect })
