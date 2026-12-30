/*
 * user32: MessageBox, MessageBoxEx, MessageBoxTimeout, MessageBoxIndirect.
 *
 * A real modal dialog as on Windows (class #32770): the text (a static control with ID 0xFFFF), the
 * MB_ICON* or MB_USERICON icon (static, ID 20), the buttons of the MB_TYPEMASK value in Windows' order
 * with their IDs (IDOK ... IDCONTINUE, IDHELP for MB_HELP), MB_DEFBUTTON1-4 focused and default.
 *  - Escape and the close box: IDCANCEL when there is a Cancel button, IDOK for a lone OK button,
 *    nothing otherwise (MB_YESNO, MB_ABORTRETRYIGNORE). Help sends WM_HELP to the callback or owner and
 *    does not close. MessageBoxTimeout returns IDTIMEOUT (32000) when the time runs out.
 *  - Modality: the owner's top-level window is disabled (MB_APPLMODAL, MB_SYSTEMMODAL); MB_TASKMODAL
 *    without an owner disables the thread's top-level windows. MB_TOPMOST and MB_SYSTEMMODAL are
 *    topmost. Extended styles as Windows': WS_EX_CONTROLPARENT | WS_EX_WINDOWEDGE, WS_EX_DLGMODALFRAME
 *    unless system modal, WS_EX_TOPMOST as said.
 *  - Ctrl+C (and Ctrl+Insert) put Windows' text form of the box on the clipboard.
 *  - Errors: an unknown MB_TYPEMASK value fails with ERROR_INVALID_MSGBOX_STYLE, an owner that is no
 *    window with ERROR_INVALID_WINDOW_HANDLE, a box a CBT hook refuses to create returns 0.
 *
 * Policy for runs nobody can answer (tt_msgbox_auto in user32.cpp, shared with shlwapi's SHMessageBoxCheck): without
 * a Wayland compositor, or with TITANIA_MSGBOX=auto, the box is not shown: it is logged
 * ("MessageBox [caption]: text") and answered at once, affirmatively: IDOK, IDYES, IDIGNORE
 * (abort/retry/ignore), IDCANCEL (retry/cancel, so a retry loop ends), IDCONTINUE. TITANIA_MSGBOX=dialog
 * shows the dialog even without a compositor (tests drive it). Every box is logged either way.
 */
#include "ui.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/k32_alloc.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>
#include <unordered_set>

using namespace tt_ui;
void tt_relay_dump(int n);   /* TITANIA_RELAY: the calls that led to a message box */
void tt_log_stack_callers(const char *what);   /* src/loader.cpp */
void tt_diag_dump_open_files(const char *reason);   /* src/file.cpp */
void tt_wine_dbg_flush(void);   /* unixlib.cpp: the thread's unfinished __wine_dbg_output line */
extern "C" void tt_user32_modify_startup_flags(DWORD clear_mask, DWORD set_mask);

/* the button texts by ID - 1 (IDOK .. IDCONTINUE): the dialog's, MB_GetString's and user32's string bundle 51 */
const char16_t *const tt_mb_button_text[11] = { u"OK", u"Cancel", u"&Abort", u"&Retry", u"&Ignore", u"&Yes", u"&No", u"&Close",
                                                u"Help", u"&Try Again", u"&Continue" };

namespace {

enum { IDOK_ = 1, IDCANCEL_ = 2, IDABORT_ = 3, IDRETRY_ = 4, IDIGNORE_ = 5, IDYES_ = 6, IDNO_ = 7, IDHELP_ = 9, IDTRYAGAIN_ = 10,
       IDCONTINUE_ = 11, IDTIMEOUT_ = 32000 };
enum : UINT { MB_TYPEMASK_ = 0xF, MB_ICONMASK_ = 0xF0, MB_USERICON_ = 0x80, MB_DEFMASK_ = 0xF00, MB_MODEMASK_ = 0x3000, MB_SYSTEMMODAL_ = 0x1000,
              MB_TASKMODAL_ = 0x2000, MB_HELP_ = 0x4000, MB_TOPMOST_ = 0x40000 };
constexpr int ID_TEXT = 0xFFFF, ID_ICON = 20;
constexpr int WM_COMMAND_ = 0x111, WM_INITDIALOG_ = 0x110, WM_TIMER_ = 0x113, WM_KEYDOWN_ = 0x100, WM_COPY_ = 0x301, WM_HELP_ = 0x53,
              WM_CLOSE_ = 0x10;

struct MSGBOXPARAMSW_ { UINT cbSize; HWND hwndOwner; HINSTANCE hInstance; LPCWSTR lpszText, lpszCaption; DWORD dwStyle; LPCWSTR lpszIcon;
                        DWORD_PTR dwContextHelpId; void *lpfnMsgBoxCallback; DWORD dwLanguageId; };
struct HELPINFO_ { UINT cbSize; int iContextType, iCtrlId; HANDLE hItemHandle; DWORD_PTR dwContextId; POINT MousePos; };

struct button { int id; const char16_t *text; };
button btn(int id) { return { id, tt_mb_button_text[id - 1] }; }
/* the buttons of each MB_TYPEMASK value, left to right */
int buttons_of(UINT type, button *out)
{
    const button OK = btn(IDOK_), CANCEL = btn(IDCANCEL_), ABORT = btn(IDABORT_), RETRY = btn(IDRETRY_), IGNORE = btn(IDIGNORE_),
                 YES = btn(IDYES_), NO = btn(IDNO_), TRY = btn(IDTRYAGAIN_), CONT = btn(IDCONTINUE_);
    int n = 0;
    switch (type & MB_TYPEMASK_) {
    case 0: out[n++] = OK; break;
    case 1: out[n++] = OK; out[n++] = CANCEL; break;
    case 2: out[n++] = ABORT; out[n++] = RETRY; out[n++] = IGNORE; break;
    case 3: out[n++] = YES; out[n++] = NO; out[n++] = CANCEL; break;
    case 4: out[n++] = YES; out[n++] = NO; break;
    case 5: out[n++] = RETRY; out[n++] = CANCEL; break;
    case 6: out[n++] = CANCEL; out[n++] = TRY; out[n++] = CONT; break;
    default: return 0;
    }
    if (type & MB_HELP_) out[n++] = btn(IDHELP_);
    return n;
}
int auto_answer(UINT type)
{
    switch (type & MB_TYPEMASK_) {
    case 2: return IDIGNORE_;
    case 3: case 4: return IDYES_;
    case 5: return IDCANCEL_;
    case 6: return IDCONTINUE_;
    default: return IDOK_;
    }
}

struct box {
    MSGBOXPARAMSW_ snap = {};
    const MSGBOXPARAMSW_ *p = &snap;
    HWND hwnd = nullptr;
    std::u16string text, caption, icon_name;
    button b[5]; int nb = 0;
    DWORD timeout = 0;
    std::vector<HWND> disabled;   /* MB_TASKMODAL: the thread's windows disabled while the box is up */
    bool has_cancel() const { for (int i = 0; i < nb; i++) if (b[i].id == IDCANCEL_) return true; return false; }
};
pthread_mutex_t g_pending_boxes_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<box *> g_pending_boxes;
void unpending_box(void *p) { tt::ScopedLock l(g_pending_boxes_lock); g_pending_boxes.erase((box *)p); }
bool claim_pending_box(box *m) { tt::ScopedLock l(g_pending_boxes_lock); return g_pending_boxes.erase(m) != 0; }

DWORD load_res_u16(HINSTANCE inst, UINT id, std::u16string &out)
{
    UI("user32", LoadStringW, int (WINAPI *)(HINSTANCE, UINT, LPWSTR, int));
    if (!LoadStringW_) return 0;
    const WCHAR *res = nullptr;
    int len = LoadStringW_(inst, id, (LPWSTR)&res, 0);
    if (len <= 0 || !res) return 0;
    if (!tt::try_str_reset_resize(out, (size_t)len)) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_peek_copy(&out[0], res, (size_t)len * sizeof(WCHAR))) { out.clear(); return ERROR_NOACCESS; }
    size_t nul = out.find(u'\0');
    if (nul != std::u16string::npos) out.resize(nul);
    return 0;
}

DWORD res_string_w(HINSTANCE inst, LPCWSTR s, std::u16string &out)
{
    out.clear();
    if (!s) return 0;
    if ((uintptr_t)s >> 16) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(s, SIZE_MAX / sizeof(WCHAR), &len)) return ERROR_NOACCESS;
        if (!tt::try_str_reset_resize(out, len)) return ERROR_NOT_ENOUGH_MEMORY;
        if (len && !tt_peek_copy(&out[0], s, len * sizeof(WCHAR))) { out.clear(); return ERROR_NOACCESS; }
        return 0;
    }
    return load_res_u16(inst, (UINT)(uintptr_t)s, out);
}
DWORD res_string_a(HINSTANCE inst, LPCSTR s, std::u16string &out)
{
    out.clear();
    if (!s) return 0;
    if ((uintptr_t)s >> 16) {
        size_t len = 0;
        if (!tt_safe_strnlen(s, 1, SIZE_MAX, &len)) return ERROR_NOACCESS;
        std::string tmp;
        if (!tt::try_str_reset_resize(tmp, len)) return ERROR_NOT_ENOUGH_MEMORY;
        if (len && !tt_peek_copy(&tmp[0], s, len)) return ERROR_NOACCESS;
        if (!len) return 0;
        UI("kernel32", MultiByteToWideChar, int (WINAPI *)(UINT, DWORD, const char *, int, WCHAR *, int));
        int n = MultiByteToWideChar_(0 /* CP_ACP */, 0, tmp.c_str(), -1, nullptr, 0);
        if (n <= 0) return 0;
        if (!tt::try_str_reset_resize(out, (size_t)n)) return ERROR_NOT_ENOUGH_MEMORY;
        MultiByteToWideChar_(0, 0, tmp.c_str(), -1, (WCHAR *)out.data(), n);
        out.resize(tt_wcslen((const WCHAR *)out.c_str()));
        return 0;
    }
    return load_res_u16(inst, (UINT)(uintptr_t)s, out);
}

static const WCHAR *const BOX_PROP = (const WCHAR *)u"MsgBoxData", *OLDPROC_PROP = (const WCHAR *)u"MsgBoxOldProc";
box *box_of(HWND h) { UI("user32", GetPropW, HANDLE (WINAPI *)(HWND, LPCWSTR)); return (box *)GetPropW_(h, BOX_PROP); }
void cleanup_box(void *p)
{
    box *m = (box *)p;
    if (!m) return;
    unpending_box(m);
    if (m->hwnd) {
        UI("user32", RemovePropW, HANDLE (WINAPI *)(HWND, LPCWSTR));
        if (RemovePropW_) RemovePropW_(m->hwnd, BOX_PROP);
        m->hwnd = nullptr;
    }
    std::vector<HWND> d;
    d.swap(m->disabled);
    delete m;
    if (!d.empty()) {
        UI("user32", EnableWindow, BOOL (WINAPI *)(HWND, BOOL));
        for (HWND w : d) EnableWindow_(w, TRUE);
    }
}

/* Windows' text form of a message box (Ctrl+C) */
void copy_text(HWND dlg)
{
    box *m = box_of(dlg);
    if (!m) return;
    static const char16_t line[] = u"---------------------------\r\n";
    std::u16string s = line;
    s += m->caption; s += u"\r\n"; s += line;
    for (char16_t c : m->text) { if (c == u'\n' && (s.empty() || s.back() != u'\r')) s += u'\r'; s += c; }
    s += u"\r\n"; s += line;
    for (int i = 0; i < m->nb; i++) { for (const char16_t *t = m->b[i].text; *t; t++) if (*t != u'&') s += *t; s += u"   "; }
    s += u"\r\n"; s += line;
    UI("user32", OpenClipboard, BOOL (WINAPI *)(HWND));
    UI("user32", EmptyClipboard, BOOL (WINAPI *)(void));
    UI("user32", SetClipboardData, HANDLE (WINAPI *)(UINT, HANDLE));
    UI("user32", CloseClipboard, BOOL (WINAPI *)(void));
    if (!OpenClipboard_(dlg)) return;
    EmptyClipboard_();
    HANDLE g = tt_GlobalAlloc(2 /* GMEM_MOVEABLE */, (s.size() + 1) * 2);
    if (g) {
        if (void *p = tt_GlobalLock(g)) {
            memcpy(p, s.c_str(), (s.size() + 1) * 2);
            tt_GlobalUnlock(g);
            if (!SetClipboardData_(13 /* CF_UNICODETEXT */, g)) tt_GlobalFree(g);
        } else {
            tt_GlobalFree(g);
        }
    }
    CloseClipboard_();
}

/* the buttons have the focus: Ctrl+C and Ctrl+Insert reach them, not the dialog */
LRESULT WINAPI button_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    UI("user32", GetPropW, HANDLE (WINAPI *)(HWND, LPCWSTR));
    UI("user32", CallWindowProcW, LRESULT (WINAPI *)(void *, HWND, UINT, WPARAM, LPARAM));
    UI("user32", GetParent, HWND (WINAPI *)(HWND));
    void *old = (void *)GetPropW_(h, OLDPROC_PROP);
    if (msg == WM_KEYDOWN_ && (wp == 'C' || wp == 0x2D /* VK_INSERT */) && key_down(0x11 /* VK_CONTROL */)) { copy_text(GetParent_(h)); return 0; }
    return old ? CallWindowProcW_(old, h, msg, wp, lp) : 0;
}
/* as a program reads it from the window (GWLP_WNDPROC): a thunk in user32's image (include/titania.h) */
TT_IMAGE_PROCS("user32", wndproc_msgbox_button, (void *)button_proc)

void layout(HWND dlg, box *m)
{
    UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int));
    UI("user32", GetDC, HDC (WINAPI *)(HWND));
    UI("user32", ReleaseDC, int (WINAPI *)(HWND, HDC));
    UI("user32", DrawTextW, int (WINAPI *)(HDC, LPCWSTR, int, RECT *, UINT));
    UI("user32", SetWindowPos, BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT));
    UI("user32", AdjustWindowRectEx, BOOL (WINAPI *)(RECT *, DWORD, BOOL, DWORD));
    UI("user32", MonitorFromWindow, HANDLE (WINAPI *)(HWND, DWORD));
    UI("user32", GetMonitorInfoW, BOOL (WINAPI *)(HANDLE, void *));
    UI("user32", GetActiveWindow, HWND (WINAPI *)(void));
    UI("gdi32", SelectObject, HANDLE (WINAPI *)(HDC, HANDLE));
    struct MonInfo { DWORD cb; RECT mon, work; DWORD flags; };
    tt::GuestScratch<MonInfo> mi;
    RECT work = {};
    if (mi) {
        mi->cb = sizeof(MonInfo);
        if (GetMonitorInfoW_(MonitorFromWindow_(m->p->hwndOwner ? m->p->hwndOwner : GetActiveWindow_(), 1 /* MONITOR_DEFAULTTOPRIMARY */), mi.ptr))
            work = mi->work;
    }
    if (work.right <= work.left) work = { 0, 0, metric(0), metric(1) };
    int workw = work.right - work.left, workh = work.bottom - work.top;

    HANDLE font = (HANDLE)send(dlg, 0x31 /* WM_GETFONT */, 0, 0);
    HDC dc = GetDC_(dlg);
    HANDLE oldf = font ? SelectObject_(dc, font) : nullptr;
    int fh = 0, bw = 0;
    for (int i = 0; i < m->nb; i++) {
        RECT r = { 0, 0, 0, 0 };
        DrawTextW_(dc, (const WCHAR *)m->b[i].text, -1, &r, 0x400 /* DT_CALCRECT */ | 0x20 /* DT_SINGLELINE */);
        bw = std::max(bw, (int)(r.right - r.left)); fh = std::max(fh, (int)(r.bottom - r.top));
    }
    RECT tr = { 0, 0, workw * 3 / 5, 0 };
    if (!m->text.empty()) DrawTextW_(dc, (const WCHAR *)m->text.c_str(), -1, &tr, 0x400 | 0x10 /* DT_WORDBREAK */ | 0x40 /* DT_EXPANDTABS */ | 0x800 /* DT_NOPREFIX */ | 0x2000 /* DT_EDITCONTROL */);
    else tr.right = tr.bottom = 0;
    if (oldf) SelectObject_(dc, oldf);
    ReleaseDC_(dlg, dc);
    if (fh <= 0) fh = 13;
    bw = std::max(bw + 2 * fh, 75); int bh = std::max(fh * 7 / 4, 23), gap = 6, margin = 12;
    HWND icon = GetDlgItem_(dlg, ID_ICON);
    int iw = icon ? 32 : 0;
    int tw = (int)(tr.right - tr.left), th = std::min((int)(tr.bottom - tr.top), workh * 3 / 4);
    int textx = margin + (icon ? iw + margin : 0);
    int top = std::max(th, iw);
    int buttons_w = m->nb * bw + (m->nb - 1) * gap;
    int cw = std::max(textx + tw + margin, buttons_w + 2 * margin), ch = margin + top + margin + bh + margin;
    if (icon) SetWindowPos_(icon, nullptr, margin, margin + (top - iw) / 2, iw, iw, 0x14 /* SWP_NOZORDER | SWP_NOACTIVATE */);
    if (HWND t = GetDlgItem_(dlg, ID_TEXT)) SetWindowPos_(t, nullptr, textx, margin + (top - th) / 2, tw, th, 0x14);
    int x = cw - margin - buttons_w;   /* right aligned, as Windows since Vista */
    for (int i = 0; i < m->nb; i++, x += bw + gap)
        if (HWND b = GetDlgItem_(dlg, m->b[i].id)) SetWindowPos_(b, nullptr, x, ch - margin - bh, bw, bh, 0x14);
    RECT wr = { 0, 0, cw, ch };
    tt_window *w = tt_window_get(dlg);
    AdjustWindowRectEx_(&wr, w ? w->style : 0, FALSE, w ? w->exstyle : 0);
    int ww = wr.right - wr.left, wh = wr.bottom - wr.top;
    SetWindowPos_(dlg, nullptr, work.left + (workw - ww) / 2, work.top + (workh - wh) / 2, ww, wh, 0x14);
}

/* MB_TASKMODAL: the windows come back before the box goes, as on Windows, so activation can return to them
 * (review F6: they were enabled only after the box had been destroyed) */
void reenable(box *m)
{
    if (!m || m->disabled.empty()) return;
    UI("user32", EnableWindow, BOOL (WINAPI *)(HWND, BOOL));
    std::vector<HWND> d; d.swap(m->disabled);
    for (HWND w : d) EnableWindow_(w, TRUE);
}
void end_box(HWND h, box *m, INT_PTR r)
{
    UI("user32", EndDialog, BOOL (WINAPI *)(HWND, INT_PTR));
    reenable(m);
    EndDialog_(h, r);
}
INT_PTR WINAPI box_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int));
    switch (msg) {
    case WM_INITDIALOG_: {
        if (box_of(h)) return FALSE;
        box *m = (box *)lp;
        if (!m || !claim_pending_box(m)) return FALSE;
        UI("user32", SetPropW, BOOL (WINAPI *)(HWND, LPCWSTR, HANDLE));
        UI("user32", SetWindowLongPtrW, LONG_PTR (WINAPI *)(HWND, int, LONG_PTR));
        UI("user32", SetWindowPos, BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT));
        UI("user32", LoadIconW, HICON (WINAPI *)(HINSTANCE, LPCWSTR));
        UI("user32", SetTimer, UINT_PTR (WINAPI *)(HWND, UINT_PTR, UINT, void *));
        SetPropW_(h, BOX_PROP, (HANDLE)m);
        m->hwnd = h;
        DWORD type = m->p->dwStyle;
        if (HWND icon = GetDlgItem_(h, ID_ICON)) {
            static const WORD idi[] = { 0, 32513 /* IDI_HAND */, 32514 /* IDI_QUESTION */, 32515 /* IDI_EXCLAMATION */, 32516 /* IDI_ASTERISK */ };
            UINT ic = (type & MB_ICONMASK_) >> 4;
            HICON i = ic == 8 ? LoadIconW_(m->p->hInstance, m->p->lpszIcon) : LoadIconW_(nullptr, (LPCWSTR)(ULONG_PTR)idi[ic]);
            send(icon, 0x170 /* STM_SETICON */, (WPARAM)i, 0);
        }
        for (int i = 0; i < m->nb; i++) {
            HWND b = GetDlgItem_(h, m->b[i].id);
            if (!b) continue;
            SetPropW_(b, OLDPROC_PROP, (HANDLE)SetWindowLongPtrW_(b, -4 /* GWLP_WNDPROC */, (LONG_PTR)button_proc));
        }
        layout(h, m);
        bool sysmodal = (type & MB_MODEMASK_) == MB_SYSTEMMODAL_;
        if ((type & MB_TOPMOST_) || sysmodal) SetWindowPos_(h, (HWND)(LONG_PTR)-1 /* HWND_TOPMOST */, 0, 0, 0, 0, 0x213 /* SWP_NOSIZE | SWP_NOMOVE | SWP_NOACTIVATE | SWP_NOOWNERZORDER */);
        if (m->timeout) SetTimer_(h, 0x7777, m->timeout, nullptr);
        /* the default button: MB_DEFBUTTONn, the first one if there is no n-th */
        int def = (int)((type & MB_DEFMASK_) >> 8);
        if (def >= m->nb) def = 0;
        if (HWND b = GetDlgItem_(h, m->b[def].id)) {
            send(h, 0x401 /* DM_SETDEFID */, (WPARAM)m->b[def].id, 0);
            send(b, 0xF4 /* BM_SETSTYLE */, 1 /* BS_DEFPUSHBUTTON */, TRUE);
            set_focus(b);
        }
        return FALSE;   /* the focus is set */
    }
    case WM_COMMAND_: {
        box *m = box_of(h);
        int id = (int)(wp & 0xFFFF);
        if (!m) return FALSE;
        if (id == IDHELP_) {
            tt::GuestScratch<HELPINFO_> hi;
            if (!hi) return TRUE;
            tt::UnwindUndo hi_u(hi.heap ? (void *)hi.get() : nullptr, tt_heap_free);
            *hi.get() = { sizeof(HELPINFO_), 1 /* HELPINFO_WINDOW */, IDHELP_, (HANDLE)GetDlgItem_(h, IDHELP_), m->p->dwContextHelpId, {} };
            UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *));
            {
                tt::GuestScratch<POINT> pt;
                if (GetCursorPos_ && pt && GetCursorPos_(pt.get())) hi->MousePos = *pt.get();
            }
            if (m->p->lpfnMsgBoxCallback) {
                if (tt_code_callable(m->p->lpfnMsgBoxCallback)) {
                    tt::AppCall app;
                    ((void (WINAPI *)(HELPINFO_ *))m->p->lpfnMsgBoxCallback)(hi.get());
                }
            } else if (m->p->hwndOwner) send(m->p->hwndOwner, WM_HELP_, 0, (LPARAM)hi.get());
            return TRUE;
        }
        if (id == IDCANCEL_ && !m->has_cancel()) {   /* Escape or the close box */
            if ((m->p->dwStyle & MB_TYPEMASK_) == 0) end_box(h, m, IDOK_);
            return TRUE;
        }
        for (int i = 0; i < m->nb; i++) if (m->b[i].id == id) { end_box(h, m, id); return TRUE; }
        return FALSE;
    }
    case WM_CLOSE_:   /* the close box: as Escape */
        send(h, WM_COMMAND_, IDCANCEL_, 0);
        return TRUE;
    case WM_TIMER_:
        if (wp == 0x7777) { end_box(h, box_of(h), IDTIMEOUT_); return TRUE; }
        return FALSE;
    case WM_COPY_:
        copy_text(h);
        return TRUE;
    case 0x0002 /* WM_DESTROY */: {   /* destroyed some other way (WM_QUIT, the owner going) */
        if (box *m = box_of(h)) {
            UI("user32", RemovePropW, HANDLE (WINAPI *)(HWND, LPCWSTR));
            if (RemovePropW_) RemovePropW_(h, BOX_PROP);
            m->hwnd = nullptr;
            reenable(m);
        }
        return FALSE;
    }
    }
    return FALSE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("user32", dlgproc_msgbox, (void *)box_proc)

/* the dialog template (DLGTEMPLATEEX: a DWORD control ID, so the text keeps ID 0xFFFF that GetDlgItem(box, 0xffff)
 * finds; a DLGTEMPLATE's WORD 0xFFFF is -1): icon, text, buttons (positions come from layout()) */
void put_w(std::vector<WORD> &t, const char16_t *s) { do t.push_back(*s); while (*s++); }
void put_item(std::vector<WORD> &t, DWORD style, WORD id, WORD cls, const char16_t *text)
{
    while (t.size() & 1) t.push_back(0);   /* DWORD aligned */
    style |= 0x50000000;                   /* WS_CHILD | WS_VISIBLE */
    t.push_back(0); t.push_back(0); t.push_back(0); t.push_back(0);   /* help ID, extended style */
    t.push_back((WORD)style); t.push_back((WORD)(style >> 16));
    t.push_back(0); t.push_back(0); t.push_back(1); t.push_back(1); t.push_back(id); t.push_back(0);
    t.push_back(0xFFFF); t.push_back(cls);
    put_w(t, text);
    t.push_back(0);
}

/* every enabled window of the thread, hidden ones too, as Windows disables them (review F6) */
BOOL WINAPI collect_enabled(HWND h, LPARAM l)
{
    tt_window *w = tt_window_get(h);
    if (w && w->enabled) ((std::vector<HWND> *)l)->push_back(h);
    return TRUE;
}
int show_box(const MSGBOXPARAMSW_ *p, DWORD timeout, bool ansi = false)
{
    if (!p || !tt_mem_readable(p, sizeof(*p))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    box *m = new (std::nothrow) box();
    if (!m) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    m->snap = *p;
    m->p = &m->snap;
    m->timeout = timeout;
    p = m->p;
    tt::UnwindUndo u_box(m, cleanup_box);
    struct box_done { box *m; tt::UnwindUndo &u; ~box_done() { u.end(); cleanup_box(m); } } done{ m, u_box };
    m->nb = buttons_of(p->dwStyle, m->b);
    if (!m->nb) { tt_set_last_error(1438 /* ERROR_INVALID_MSGBOX_STYLE */); return 0; }
    if (p->hwndOwner && !tt_window_get(p->hwndOwner)) {
        UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
        if (!IsWindow_(p->hwndOwner)) { tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE); return 0; }
    }
    DWORD err = ansi ? res_string_a(p->hInstance, (LPCSTR)p->lpszText, m->text)
                     : res_string_w(p->hInstance, p->lpszText, m->text);
    if (err) { tt_set_last_error(err); return 0; }
    if (!p->lpszCaption) {
        m->caption = u"Error";
    } else {
        err = ansi ? res_string_a(p->hInstance, (LPCSTR)p->lpszCaption, m->caption)
                   : res_string_w(p->hInstance, p->lpszCaption, m->caption);
        if (err) { tt_set_last_error(err); return 0; }
        if (m->caption.empty() && !((uintptr_t)p->lpszCaption >> 16)) m->caption = u"Error";
    }
    if (ansi && p->lpszIcon && ((uintptr_t)p->lpszIcon >> 16)) {
        err = res_string_a(p->hInstance, (LPCSTR)p->lpszIcon, m->icon_name);
        if (err) { tt_set_last_error(err); return 0; }
        m->snap.lpszIcon = (LPCWSTR)m->icon_name.c_str();
    }
    {
        std::u16string a = m->caption, b = m->text;
        char *c = tt_w2u((const WCHAR *)a.c_str(), -1), *t = tt_w2u((const WCHAR *)b.c_str(), -1);
        tt_wine_dbg_flush();   /* a program's err: text that explains the box comes first */
        tt_log("MessageBox [%s]: %s\n", c, t);
        free(c); free(t);
        if (tt_debug) {
#ifdef __x86_64__
            /* TITANIA_DEBUG: the program's call chain (module+offset), from seh.cpp's SIG_STACKDUMP (SIGRTMIN + 6) handler,
             * which walks this thread's host frames up to the program's and unwinds those; i386 has no such handler */
            tgkill(getpid(), gettid(), SIGRTMIN + 6);
#endif
            /* and from a scan of the stack: that walk stops at the first frame it cannot unwind (AoE3:DE's) */
            tt_log_stack_callers("MessageBox caller stack (return addresses into program modules, innermost first):");
            tt_diag_dump_flight_recorder("MessageBox");
            tt_diag_dump_open_files("MessageBox");
        }
        if (getenv("TITANIA_RELAY")) tt_relay_dump(300);   /* the calls that led to the message */
    }
    if (tt_msgbox_auto()) return auto_answer(p->dwStyle);
    if (uint8_t *peb = tt_current_peb()) {
        void *pp_raw = nullptr;
        if (tt_peek_ptr(peb + PEB_ProcessParameters, &pp_raw) && pp_raw) {
            RTL_USER_PROCESS_PARAMETERS *pp = (RTL_USER_PROCESS_PARAMETERS *)pp_raw;
            if (tt_mem_writable(&pp->WindowFlags, sizeof(pp->WindowFlags)))
                __atomic_and_fetch(&pp->WindowFlags, ~1u, __ATOMIC_ACQ_REL);   /* STARTF_USESHOWWINDOW: MessageBox consumes it even if creation is cancelled */
        }
        tt_user32_modify_startup_flags(1u /* STARTF_USESHOWWINDOW */, 0);
    }

    DWORD type = p->dwStyle;
    bool sysmodal = (type & MB_MODEMASK_) == MB_SYSTEMMODAL_;
    UINT ic = (type & MB_ICONMASK_) >> 4;
    bool icon = (ic >= 1 && ic <= 4) || (ic == 8 && p->lpszIcon);
    tt::BoxVec<WORD> tb;
    if (!tb.v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    std::vector<WORD> &t = *tb.v;
    DWORD style = 0x80000000 | 0x00C00000 | 0x00080000 | 0x40 | 0x100;   /* WS_POPUP WS_CAPTION WS_SYSMENU DS_SETFONT DS_NOIDLEMSG */
    if (!sysmodal) style |= 0x80;   /* DS_MODALFRAME: WS_EX_DLGMODALFRAME, which a system modal box lacks */
    DWORD ex = 0x10000 /* WS_EX_CONTROLPARENT */ | 0x100 /* WS_EX_WINDOWEDGE */;
    if ((type & MB_TOPMOST_) || sysmodal) ex |= 0x8 /* WS_EX_TOPMOST */;
    t.push_back(1); t.push_back(0xFFFF); t.push_back(0); t.push_back(0);   /* DLGTEMPLATEEX version 1, help ID */
    t.push_back((WORD)ex); t.push_back((WORD)(ex >> 16)); t.push_back((WORD)style); t.push_back((WORD)(style >> 16));
    t.push_back((WORD)((icon ? 1 : 0) + 1 + m->nb)); t.push_back(0); t.push_back(0); t.push_back(100); t.push_back(50);
    t.push_back(0); t.push_back(0);   /* no menu, the dialog class */
    put_w(t, m->caption.c_str());
    t.push_back(8); t.push_back(400 /* FW_NORMAL */); t.push_back(0x0100 /* not italic, DEFAULT_CHARSET */); put_w(t, u"MS Shell Dlg");
    if (icon) put_item(t, 0x3 /* SS_ICON */, ID_ICON, 0x82, u"");
    put_item(t, 0x80 /* SS_NOPREFIX */ | 0x2000 /* SS_EDITCONTROL */, ID_TEXT, 0x82, m->text.c_str());
    for (int i = 0; i < m->nb; i++) put_item(t, 0x10000 /* WS_TABSTOP */ | (i == 0 ? 0x20000u /* WS_GROUP */ : 0u), (WORD)m->b[i].id, 0x80, m->b[i].text);

    /* MB_TASKMODAL without an owner: every enabled top-level window of the thread is disabled meanwhile */
    if ((type & MB_MODEMASK_) == MB_TASKMODAL_ && !p->hwndOwner) {
        UI("user32", EnumThreadWindows, BOOL (WINAPI *)(DWORD, BOOL (WINAPI *)(HWND, LPARAM), LPARAM));
        UI("kernel32", GetCurrentThreadId, DWORD (WINAPI *)(void));
        EnumThreadWindows_(GetCurrentThreadId_(), collect_enabled, (LPARAM)&m->disabled);
        UI("user32", EnableWindow, BOOL (WINAPI *)(HWND, BOOL));
        for (HWND h : m->disabled) EnableWindow_(h, FALSE);
    }
    UI("user32", DialogBoxIndirectParamW, INT_PTR (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
    bool reg_ok = false;
    {
        tt::ScopedLock l(g_pending_boxes_lock);
        if (tt::try_hash_insert_probe(g_pending_boxes)) {
            g_pending_boxes.insert(m);
            reg_ok = true;
        }
    }
    if (!reg_ok) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    INT_PTR r = DialogBoxIndirectParamW_(nullptr, t.data(), p->hwndOwner, (void *)box_proc, (LPARAM)m);
    return r < 0 ? 0 : (int)r;   /* not created (a CBT hook refused it): 0 */
}

} // namespace

static WINAPI int tt_MessageBoxIndirectW(const MSGBOXPARAMSW_ *p) { return show_box(p, 0, false); }
static WINAPI int tt_MessageBoxIndirectA(const MSGBOXPARAMSW_ *p) { return show_box(p, 0, true); }
static int box_w(HWND h, LPCWSTR text, LPCWSTR caption, UINT type, WORD lang, DWORD timeout)
{
    MSGBOXPARAMSW_ p = { sizeof p, h, nullptr, text, caption, type, nullptr, 0, nullptr, lang };
    return show_box(&p, timeout, false);
}
static int box_a(HWND h, LPCSTR text, LPCSTR caption, UINT type, WORD lang, DWORD timeout)
{
    MSGBOXPARAMSW_ p = { sizeof p, h, nullptr, (LPCWSTR)text, (LPCWSTR)caption, type, nullptr, 0, nullptr, lang };
    return show_box(&p, timeout, true);
}
static WINAPI int tt_MessageBoxW(HWND h, LPCWSTR t, LPCWSTR c, UINT type) { return box_w(h, t, c, type, 0, 0); }
static WINAPI int tt_MessageBoxA(HWND h, LPCSTR t, LPCSTR c, UINT type) { return box_a(h, t, c, type, 0, 0); }
static WINAPI int tt_MessageBoxExW(HWND h, LPCWSTR t, LPCWSTR c, UINT type, WORD l) { return box_w(h, t, c, type, l, 0); }
static WINAPI int tt_MessageBoxExA(HWND h, LPCSTR t, LPCSTR c, UINT type, WORD l) { return box_a(h, t, c, type, l, 0); }
/* a timeout of 0 never times out (Windows: INFINITE and 0 alike) */
static WINAPI int tt_MessageBoxTimeoutW(HWND h, LPCWSTR t, LPCWSTR c, UINT type, WORD l, DWORD ms) { return box_w(h, t, c, type, l, ms == 0xFFFFFFFF ? 0 : ms); }
static WINAPI int tt_MessageBoxTimeoutA(HWND h, LPCSTR t, LPCSTR c, UINT type, WORD l, DWORD ms) { return box_a(h, t, c, type, l, ms == 0xFFFFFFFF ? 0 : ms); }

TT_EXPORTS("user32", msgbox,
    TT_X(MessageBoxW), TT_X(MessageBoxA), TT_X(MessageBoxExW), TT_X(MessageBoxExA), TT_X(MessageBoxTimeoutW), TT_X(MessageBoxTimeoutA),
    TT_X(MessageBoxIndirectW), TT_X(MessageBoxIndirectA))
