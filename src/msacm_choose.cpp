/*
 * msacm32's selection dialogs: acmFormatChooseA/W (the "Sound Selection" dialog: a format tag list and the
 * formats of the chosen tag, from acmFormatEnum restricted by fdwEnum/pwfxEnum) and acmFilterChooseA/W.
 *
 * A Titania Win32 dialog (in-memory template) with Windows' control IDs (msacmdlg.h), so app templates
 * (ACMFORMATCHOOSE_STYLEF_ENABLETEMPLATE / ENABLETEMPLATEHANDLE) and hooks work on it. The A forms convert to
 * the W form. The built-in drivers have no filters, so acmFilterChoose validates and answers MMSYSERR_NODRIVER,
 * as Windows does when no driver offers a filter.
 */
#include "ui.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/unwind_undo.h"
#include <climits>
#include <cstdint>
#include <vector>

bool tt_global_is_handle_table(const void *p);                  /* kernel32_heap.cpp */
bool tt_global_owned_size(const void *p, size_t *n);            /* kernel32_heap.cpp */
bool tt_dialog_template_valid(const void *tpl, size_t limit);   /* dialog.cpp */

namespace {

typedef UINT MMRESULT;

#pragma pack(push, 1)   /* msacm.h is byte-packed */
template <class C> struct CHOOSE {   /* ACMFORMATCHOOSE and ACMFILTERCHOOSE share this layout */
    DWORD cbStruct, fdwStyle; HWND hwndOwner; void *pwfx; DWORD cbwfx; const C *pszTitle;
    C szTag[48], szItem[128]; C *pszName; DWORD cchName; DWORD fdwEnum; void *pwfxEnum;
    HINSTANCE hInstance; const C *pszTemplateName; LPARAM lCustData; UINT (WINAPI *pfnHook)(HWND, UINT, WPARAM, LPARAM);
};
struct FMTDETAILS { DWORD cbStruct, dwFormatIndex, dwFormatTag, fdwSupport; void *pwfx; DWORD cbwfx; WCHAR szFormat[128]; };
struct TAGDETAILS { DWORD cbStruct, dwFormatTagIndex, dwFormatTag, cbFormatSize, fdwSupport, cStandardFormats; WCHAR szFormatTag[48]; };
#pragma pack(pop)
static_assert(sizeof(CHOOSE<WCHAR>) == (sizeof(void *) == 8 ? 444 : 408) && sizeof(CHOOSE<char>) == (sizeof(void *) == 8 ? 268 : 232));
static_assert(offsetof(CHOOSE<WCHAR>, szTag) == (sizeof(void *) == 8 ? 36 : 24) && offsetof(CHOOSE<WCHAR>, pfnHook) == (sizeof(void *) == 8 ? 436 : 404));

constexpr MMRESULT NOERROR_ = 0, ERROR_ = 1, INVALHANDLE = 5, NODRIVER = 6, NOMEM = 7, NOTSUPPORTED = 8, INVALFLAG = 10, INVALPARAM = 11,
                   NOTPOSSIBLE = 512, CANCELED = 515;   /* ACMERR_BASE + 0, + 3 */
constexpr DWORD S_SHOWHELP = 4, S_HOOK = 8, S_TEMPLATE = 0x10, S_TEMPLATEHANDLE = 0x20, S_INIT = 0x40, S_CONTEXTHELP = 0x80;
constexpr DWORD FE_CONVERT = 0x100000, FE_SUGGEST = 0x200000;
constexpr DWORD FE_NEEDS_REF = 0x10000 | 0x20000 | 0x40000 | 0x80000 | FE_CONVERT | FE_SUGGEST;   /* WFORMATTAG .. SUGGEST read pwfxEnum */
enum { ID_HELP = 9, ID_TAG = 101, ID_FORMAT = 102 };
enum : UINT { WM_NCDESTROY_ = 0x0082, WM_INITDIALOG_ = 0x110, WM_COMMAND_ = 0x111, CB_ADDSTRING = 0x143, CB_GETCOUNT = 0x146,
              CB_GETCURSEL = 0x147, CB_RESETCONTENT = 0x14B, CB_SETCURSEL = 0x14E, CB_GETITEMDATA = 0x150, CB_SETITEMDATA = 0x151 };

struct Entry { WORD tag; std::vector<BYTE> wfx; WCHAR text[128]; };
struct Tag { WORD tag; WCHAR name[48]; };
struct State {
    CHOOSE<WCHAR> *c;
    std::vector<BYTE> init_wfx;
    std::vector<Entry> entries;
    std::vector<Tag> tags;
};

size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
void wcopy(WCHAR *dst, const WCHAR *src, size_t cap) { size_t i = 0; for (; src[i] && i + 1 < cap; i++) dst[i] = src[i]; dst[i] = 0; }
void wcopy_unaligned(void *dst, const WCHAR *src, size_t cap)
{
    size_t n = 0;
    while (src[n] && n + 1 < cap) n++;
    memcpy(dst, src, n * 2);
    WCHAR z = 0;
    memcpy((BYTE *)dst + n * 2, &z, 2);
}
void w2a(const WCHAR *w, char *out, size_t cap)
{
    if (!cap) return;
    if (cap == 1) { out[0] = 0; return; }
    size_t lim = cap > INT_MAX ? INT_MAX : cap;
    int n = tt_utf16_to_acp(w, (int)wlen(w), out, (int)lim - 1);
    if (n >= 0) { out[n] = 0; return; }
    /* truncated: convert in full and keep the prefix that fits */
    tt::A8 a(w);
    if (!a.c_str()) { out[0] = 0; return; }
    size_t len = strlen(a.c_str());
    if (len >= cap) len = cap - 1;
    memcpy(out, a.c_str(), len);
    out[len] = 0;
}
HWND dlg_item(HWND d, int id) { UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int)); return GetDlgItem_(d, id); }
LRESULT send_w(HWND h, UINT m, WPARAM w, LPARAM l) { UI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM)); return SendMessageW_(h, m, w, l); }
/* CBS_SORT can move earlier items on later CB_ADDSTRINGs: locate the target by its item data after the loop */
void select_by_data(HWND cb, bool have_want, size_t want_data)
{
    LRESULT sel = 0;
    if (have_want) {
        LRESULT n = send_w(cb, CB_GETCOUNT, 0, 0);
        for (LRESULT k = 0; k < n; k++)
            if ((size_t)send_w(cb, CB_GETITEMDATA, (WPARAM)k, 0) == want_data) { sel = k; break; }
    }
    send_w(cb, CB_SETCURSEL, (WPARAM)sel, 0);
}

BOOL WINAPI collect(HANDLE, void *p, DWORD_PTR inst, DWORD)
{
    auto *d = (FMTDETAILS *)p;
    auto *s = (State *)inst;
    WORD cb = 0;
    size_t size = 16;
    if (d->dwFormatTag != 1 /* PCM: no cbSize */) {
        if (d->cbwfx >= 18) { memcpy(&cb, (BYTE *)d->pwfx + 16, 2); size = 18 + (size_t)cb; }
        else size = d->cbwfx;
    }
    size_t take = size < d->cbwfx ? size : d->cbwfx;
    Entry e{ (WORD)d->dwFormatTag, std::vector<BYTE>((BYTE *)d->pwfx, (BYTE *)d->pwfx + take), {} };
    wcopy(e.text, d->szFormat, 128);
    s->entries.push_back(std::move(e));
    return TRUE;
}

/* the formats acmFormatEnum lists for fdwEnum/pwfxEnum, and their tags in that order */
MMRESULT list_formats(State &s)
{
    UI("msacm32", acmMetrics, MMRESULT (WINAPI *)(HANDLE, UINT, void *));
    UI("msacm32", acmFormatEnumW, MMRESULT (WINAPI *)(HANDLE, FMTDETAILS *, BOOL (WINAPI *)(HANDLE, void *, DWORD_PTR, DWORD), DWORD_PTR, DWORD));
    UI("msacm32", acmFormatTagDetailsW, MMRESULT (WINAPI *)(HANDLE, TAGDETAILS *, DWORD));
    DWORD max = 0;
    if (acmMetrics_(nullptr, 50 /* ACM_METRIC_MAX_SIZE_FORMAT */, &max) || !max) return NODRIVER;
    std::vector<BYTE> buf(max);
    if ((s.c->fdwEnum & (FE_CONVERT | FE_SUGGEST)) == (FE_CONVERT | FE_SUGGEST)) return INVALFLAG;
    if (s.c->fdwEnum & FE_NEEDS_REF) {
        const void *pwfx_enum = s.c->pwfxEnum;
        BYTE hdr[18] = {};
        if (!pwfx_enum || !tt_peek_copy(hdr, pwfx_enum, 16)) return INVALPARAM;
        /* WFORMATTAG..WBITSPERSAMPLE only read PCMWAVEFORMAT's 16 bytes; only CONVERT/SUGGEST inspect cbSize */
        if (s.c->fdwEnum & (FE_CONVERT | FE_SUGGEST)) {
            WORD tag = 0, cb = 0;
            memcpy(&tag, hdr, 2);
            if (tag != 1 /* PCM: no cbSize */) {
                if (!tt_peek_copy(hdr + 16, (const BYTE *)pwfx_enum + 16, 2)) return INVALPARAM;
                memcpy(&cb, hdr + 16, 2);
                size_t n = 18 + (size_t)cb;
                if (!tt_mem_readable(pwfx_enum, n)) return INVALPARAM;
                size_t head_take = 18 < max ? 18 : max;
                memcpy(buf.data(), hdr, head_take);
                if (cb && max > 18) {
                    size_t extra_take = (size_t)cb < (max - 18) ? (size_t)cb : (max - 18);
                    if (!tt_peek_copy(buf.data() + 18, (const BYTE *)pwfx_enum + 18, extra_take)) return INVALPARAM;
                }
            } else {
                memcpy(buf.data(), hdr, 16 < max ? 16 : max);
            }
        } else {
            memcpy(buf.data(), hdr, 16 < max ? 16 : max);
        }
    }
    FMTDETAILS d = {};
    d.cbStruct = sizeof d; d.pwfx = buf.data(); d.cbwfx = max;
    MMRESULT r = acmFormatEnumW_(nullptr, &d, collect, (DWORD_PTR)&s, s.c->fdwEnum);
    if (r) return r;
    for (auto &e : s.entries) {
        bool seen = false;
        for (auto &t : s.tags) seen |= t.tag == e.tag;
        if (seen) continue;
        TAGDETAILS td = {};
        td.cbStruct = sizeof td; td.dwFormatTag = e.tag;
        Tag t{ e.tag, {} };
        if (!acmFormatTagDetailsW_(nullptr, &td, 1 /* ACM_FORMATTAGDETAILSF_FORMATTAG */)) wcopy(t.name, td.szFormatTag, 48);
        s.tags.push_back(t);
    }
    return s.entries.empty() ? NODRIVER : NOERROR_;
}

bool matches_init(const State &s, const Entry &e)
{
    return (s.c->fdwStyle & S_INIT) && s.init_wfx.size() >= e.wfx.size() && !memcmp(s.init_wfx.data(), e.wfx.data(), e.wfx.size());
}

/* the format list of the selected tag; select the caller's format (INITTOWFXSTRUCT) or the first */
void fill_formats(HWND d, State &s)
{
    HWND fmt = dlg_item(d, ID_FORMAT);
    if (!fmt) return;
    send_w(fmt, CB_RESETCONTENT, 0, 0);
    HWND tag_cb = dlg_item(d, ID_TAG);
    if (!tag_cb) return;
    LRESULT ti = send_w(tag_cb, CB_GETCURSEL, 0, 0);
    if (ti < 0) return;
    /* item data comes from the control: an app template or hook may have put its own items there */
    size_t t = (size_t)send_w(tag_cb, CB_GETITEMDATA, (WPARAM)ti, 0);
    if (t >= s.tags.size()) return;
    WORD tag = s.tags[t].tag;
    bool found = false;
    size_t want_i = 0;
    for (size_t i = 0; i < s.entries.size(); i++) {
        if (s.entries[i].tag != tag) continue;
        LRESULT at = send_w(fmt, CB_ADDSTRING, 0, (LPARAM)s.entries[i].text);
        if (at >= 0) {
            send_w(fmt, CB_SETITEMDATA, (WPARAM)at, (LPARAM)i);
            if (matches_init(s, s.entries[i])) { found = true; want_i = i; }
        }
    }
    select_by_data(fmt, found, want_i);
}

void init(HWND d, State &s)
{
    UI("user32", SetWindowTextW, BOOL (WINAPI *)(HWND, const WCHAR *));
    UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
    WORD want = 1;   /* PCM, or the caller's tag */
    if ((s.c->fdwStyle & S_INIT) && s.init_wfx.size() >= 2) memcpy(&want, s.init_wfx.data(), 2);
    if (HWND tag_cb = dlg_item(d, ID_TAG)) {
        bool found = false;
        size_t want_i = 0;
        for (size_t i = 0; i < s.tags.size(); i++) {
            LRESULT at = send_w(tag_cb, CB_ADDSTRING, 0, (LPARAM)s.tags[i].name);
            if (at >= 0) {
                send_w(tag_cb, CB_SETITEMDATA, (WPARAM)at, (LPARAM)i);
                if (s.tags[i].tag == want) { found = true; want_i = i; }
            }
        }
        select_by_data(tag_cb, found, want_i);
    }
    fill_formats(d, s);
    if (HWND h = dlg_item(d, ID_HELP)) ShowWindow_(h, (s.c->fdwStyle & S_SHOWHELP) ? 5 /* SW_SHOW */ : 0 /* SW_HIDE */);
    if (s.c->pszTitle) SetWindowTextW_(d, s.c->pszTitle);   /* last: the dialog is complete once it carries its title */
}

/* OK: the selected format into pwfx, its names into the structure */
MMRESULT accept(HWND d, State &s)
{
    HWND fmt = dlg_item(d, ID_FORMAT);
    if (!fmt) return NOTPOSSIBLE;
    LRESULT fi = send_w(fmt, CB_GETCURSEL, 0, 0);
    if (fi < 0) return CANCELED;
    size_t i = (size_t)send_w(fmt, CB_GETITEMDATA, (WPARAM)fi, 0);
    if (i >= s.entries.size()) return NOTPOSSIBLE;   /* an item the dialog did not add (hook or app template) */
    const Entry &e = s.entries[i];
    if (s.c->cbwfx < e.wfx.size()) return NOTPOSSIBLE;
    void *pwfx_out = s.c->pwfx;
    if (!tt_mem_writable(pwfx_out, e.wfx.size()) || !tt_poke_copy(pwfx_out, e.wfx.data(), e.wfx.size())) return INVALPARAM;
    for (auto &t : s.tags) if (t.tag == e.tag) { wcopy_unaligned(s.c->szTag, t.name, 48); break; }
    wcopy_unaligned(s.c->szItem, e.text, 128);
    /* shortcut: named formats (the registry list behind CMB_CUSTOM) are not kept, the name is empty; add them if an app needs one */
    if (s.c->pszName && s.c->cchName) {
        WCHAR z = 0;
        if (!tt_mem_writable(s.c->pszName, sizeof(WCHAR)) || !tt_poke_copy(s.c->pszName, &z, sizeof(z))) return INVALPARAM;
    }
    return NOERROR_;
}

void end_dialog(HWND d, INT_PTR r) { UI("user32", EndDialog, BOOL (WINAPI *)(HWND, INT_PTR)); EndDialog_(d, r); }

State *state_of(HWND d)
{
    UI("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    return (State *)GetPropW_(d, (const WCHAR *)u"tt_acmchoose");
}

bool call_hook(const CHOOSE<WCHAR> *c, HWND d, UINT msg, WPARAM wp, LPARAM lp, UINT *out = nullptr)
{
    if (!(c->fdwStyle & S_HOOK)) return false;
    UINT (WINAPI *hook)(HWND, UINT, WPARAM, LPARAM) = nullptr;
    if (!tt_peek_copy(&hook, &c->pfnHook, sizeof hook) || !tt_code_callable((const void *)hook)) return false;
    UINT r = 0;
    { tt::AppCall app; r = hook(d, msg, wp, lp); }
    if (out) *out = r;
    return true;
}

INT_PTR WINAPI choose_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    State *s = state_of(d);
    if (msg == WM_INITDIALOG_) {
        UI("user32", SetPropW, BOOL (WINAPI *)(HWND, const WCHAR *, HANDLE));
        s = (State *)lp;
        SetPropW_(d, (const WCHAR *)u"tt_acmchoose", (HANDLE)s);
        init(d, *s);
        /* the hook sees WM_INITDIALOG after the lists are filled, with lCustData (as for the common dialogs) */
        UINT hr = 0;
        if (call_hook(s->c, d, msg, wp, s->c->lCustData, &hr)) return (INT_PTR)hr;
        return TRUE;
    }
    if (!s) return FALSE;
    if (msg == WM_NCDESTROY_) {
        /* remove in WM_NCDESTROY (not WM_DESTROY) so hooks still receive WM_DESTROY, child teardown and WM_NCDESTROY */
        UI("user32", RemovePropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
        RemovePropW_(d, (const WCHAR *)u"tt_acmchoose");
        call_hook(s->c, d, msg, wp, lp);
        return FALSE;
    }
    UINT r = 0;
    if (call_hook(s->c, d, msg, wp, lp, &r) && r) return (INT_PTR)r;
    if (msg != WM_COMMAND_) return FALSE;
    switch (UI_LOWORD(wp)) {
    case 1 /* IDOK */: end_dialog(d, accept(d, *s)); return TRUE;
    case 2 /* IDCANCEL */: end_dialog(d, CANCELED); return TRUE;
    case ID_TAG: if (UI_HIWORD(wp) == 1 /* CBN_SELCHANGE */) fill_formats(d, *s); return TRUE;
    case ID_HELP: {
        UI("user32", RegisterWindowMessageW, UINT (WINAPI *)(const WCHAR *));
        UI("user32", SendMessageW, LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM));
        if ((s->c->fdwStyle & S_SHOWHELP) && s->c->hwndOwner) SendMessageW_(s->c->hwndOwner, RegisterWindowMessageW_((const WCHAR *)u"acmchoose_help"), 0, 0);
        return TRUE;
    }
    }
    return FALSE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("msacm32", dlgproc_choose, (void *)choose_proc)

/* the default template: msacm32's layout and control IDs */
struct Tpl {
    std::vector<WORD> t;
    void w(const char16_t *s) { do t.push_back(*s); while (*s++); }
    Tpl()
    {
        DWORD style = 0x80000000 | 0x00C00000 | 0x00080000 | 0x80 | 0x800 | 0x40;   /* WS_POPUP WS_CAPTION WS_SYSMENU DS_MODALFRAME DS_CENTER DS_SETFONT */
        t = { (WORD)style, (WORD)(style >> 16), 0, 0, 0, 0, 0, 225, 78, 0, 0 };
        w(u"Sound Selection");
        t.push_back(8); w(u"MS Shell Dlg");
        item(0, 5, 7, 40, 8, 0xFFFF, 0x82, u"&Format:");
        item(0x10000 | 0x200003 /* WS_TABSTOP CBS_DROPDOWNLIST WS_VSCROLL */, 50, 5, 170, 100, ID_TAG, 0x85, u"");
        item(0, 5, 26, 40, 8, 0xFFFF, 0x82, u"&Attributes:");
        item(0x10000 | 0x200003, 50, 24, 170, 100, ID_FORMAT, 0x85, u"");
        item(0x10000 | 1 /* BS_DEFPUSHBUTTON */, 50, 58, 50, 14, 1, 0x80, u"OK");
        item(0x10000, 105, 58, 50, 14, 2, 0x80, u"Cancel");
        item(0x10000, 160, 58, 50, 14, ID_HELP, 0x80, u"&Help");
    }
    void item(DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls, const char16_t *text)
    {
        while (t.size() & 1) t.push_back(0);   /* DLGITEMTEMPLATE is DWORD aligned */
        style |= 0x50000000;                   /* WS_CHILD | WS_VISIBLE */
        t.insert(t.end(), { (WORD)style, (WORD)(style >> 16), 0, 0, (WORD)x, (WORD)y, (WORD)cx, (WORD)cy, id, 0xFFFF, cls });
        w(text);
        t.push_back(0);
        t[4]++;
    }
};

/* checks shared by both choosers: snapshot + validate structure, flags, owner, hook, outputs, and template */
template <class C> MMRESULT check_and_snap(const CHOOSE<C> *p, CHOOSE<C> &out)
{
    DWORD cb = 0;
    if (!p || !tt_peek_copy(&cb, p, sizeof cb) || cb < sizeof(CHOOSE<C>)) return INVALPARAM;
    if (!tt_mem_writable((void *)p, sizeof(CHOOSE<C>))) return INVALPARAM;
    if (!tt_peek_copy(&out, p, sizeof(CHOOSE<C>))) return INVALPARAM;
    if (!out.pwfx) return INVALPARAM;
    if (out.cbwfx && !tt_mem_writable(out.pwfx, out.cbwfx)) return INVALPARAM;
    if (out.pszName && out.cchName && !tt_probe_write_array(out.pszName, out.cchName, sizeof(C))) return INVALPARAM;
    if (out.fdwStyle & ~(S_SHOWHELP | S_HOOK | S_TEMPLATE | S_TEMPLATEHANDLE | S_INIT | S_CONTEXTHELP)) return INVALFLAG;
    if (out.hwndOwner) {
        UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
        if (!IsWindow_(out.hwndOwner)) return INVALHANDLE;
    }
    if ((out.fdwStyle & S_HOOK) && !tt_code_callable((const void *)out.pfnHook)) return INVALPARAM;
    if ((out.fdwStyle & S_TEMPLATEHANDLE) && !out.hInstance) return INVALHANDLE;
    if ((out.fdwStyle & S_TEMPLATE) && !(out.fdwStyle & S_TEMPLATEHANDLE) && (!out.hInstance || !out.pszTemplateName)) return INVALHANDLE;
    return NOERROR_;
}

INT_PTR run_dialog_indirect(const void *tpl, HWND owner, LPARAM lp, bool ansi)
{
    UI("user32", DialogBoxIndirectParamW, INT_PTR (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
    UI("user32", DialogBoxIndirectParamA, INT_PTR (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
    return ansi ? DialogBoxIndirectParamA_(nullptr, tpl, owner, (void *)choose_proc, lp)
                : DialogBoxIndirectParamW_(nullptr, tpl, owner, (void *)choose_proc, lp);
}

MMRESULT format_choose(CHOOSE<WCHAR> *c, bool ansi, const char *ansi_tpl = nullptr)
{
    UI("user32", DialogBoxParamW, INT_PTR (WINAPI *)(HINSTANCE, const WCHAR *, HWND, void *, LPARAM));
    UI("user32", DialogBoxParamA, INT_PTR (WINAPI *)(HINSTANCE, const char *, HWND, void *, LPARAM));
    State s{ c, {}, {}, {} };
    if ((c->fdwStyle & S_INIT) && c->cbwfx) {
        size_t cap = c->cbwfx < 65536u ? (size_t)c->cbwfx : 65536u;
        const void *pwfx_in = c->pwfx;
        if (!pwfx_in || !tt_mem_readable(pwfx_in, cap)) return INVALPARAM;
        if (!tt::try_vec_grow(s.init_wfx, cap)) return NOMEM;
        s.init_wfx.resize(cap);
        if (!tt_peek_copy(s.init_wfx.data(), pwfx_in, cap)) return INVALPARAM;
    }
    if (MMRESULT r = list_formats(s)) return r;
    INT_PTR r;
    if (c->fdwStyle & S_TEMPLATEHANDLE) {
        /* hInstance holds a dialog template: a global memory handle, or (as comdlg32 accepts) a raw template
         * pointer (e.g. LockResource or a static template at any DWORD alignment). Never treat an address inside
         * kernel32_heap's moveable-handle slab as a raw template pointer (freed/discarded handles live there). */
        const void *t = nullptr;
        HANDLE locked_h = nullptr;
        size_t limit = SIZE_MAX;
        if (tt_global_is_handle_table(c->hInstance)) {
            t = tt_GlobalLock((HANDLE)c->hInstance);
            if (!t) return INVALHANDLE;
            locked_h = (HANDLE)c->hInstance;
            limit = tt_heap_size(t);
            if (limit == (size_t)-1) {
                tt_GlobalUnlock(locked_h);
                return INVALHANDLE;
            }
        } else {
            size_t gsz = 0;
            if (tt_global_owned_size(c->hInstance, &gsz)) limit = gsz;
            t = c->hInstance;
        }
        if (!tt_dialog_template_valid(t, limit)) {
            if (locked_h) tt_GlobalUnlock(locked_h);
            return INVALHANDLE;
        }
        tt::UnwindUndo unlock_undo(locked_h, [](void *h) { if (h) tt_GlobalUnlock((HANDLE)h); });
        r = run_dialog_indirect(t, c->hwndOwner, (LPARAM)&s, ansi);
        unlock_undo.end();
        if (locked_h) tt_GlobalUnlock(locked_h);
    } else if (c->fdwStyle & S_TEMPLATE) {
        r = ansi ? DialogBoxParamA_(c->hInstance, ansi_tpl, c->hwndOwner, (void *)choose_proc, (LPARAM)&s)
                 : DialogBoxParamW_(c->hInstance, c->pszTemplateName, c->hwndOwner, (void *)choose_proc, (LPARAM)&s);
    } else {
        Tpl t;
        r = run_dialog_indirect(t.t.data(), c->hwndOwner, (LPARAM)&s, ansi);
    }
    if (r == -1) return (c->fdwStyle & (S_TEMPLATE | S_TEMPLATEHANDLE)) ? INVALHANDLE : ERROR_;
    return (MMRESULT)r;
}

}   // namespace

static WINAPI MMRESULT tt_acmFormatChooseW(CHOOSE<WCHAR> *c)
{
    CHOOSE<WCHAR> snap{};
    if (MMRESULT r = check_and_snap(c, snap)) return r;
    std::u16string title_snap, tpl_snap;
    if (snap.pszTitle) {
        bool oom = false;
        if (!tt_peek_guest_wstr(snap.pszTitle, title_snap, false, &oom)) return oom ? NOMEM : INVALPARAM;
        snap.pszTitle = (const WCHAR *)title_snap.c_str();
    }
    if ((snap.fdwStyle & S_TEMPLATE) && !(snap.fdwStyle & S_TEMPLATEHANDLE) && (uintptr_t)snap.pszTemplateName >= 0x10000u) {
        bool oom = false;
        if (!tt_peek_guest_wstr(snap.pszTemplateName, tpl_snap, false, &oom)) return oom ? NOMEM : INVALPARAM;
        snap.pszTemplateName = (const WCHAR *)tpl_snap.c_str();
    }
    MMRESULT r = format_choose(&snap, false);
    if (r == NOERROR_) {
        if (!tt_mem_writable(c, sizeof *c)) return INVALPARAM;
        memcpy(c->szTag, snap.szTag, sizeof c->szTag);
        memcpy(c->szItem, snap.szItem, sizeof c->szItem);
    }
    return r;
}

/* ANSI dialog (so ACMFORMATCHOOSEHOOKPROCA receives ANSI messages); strings come back in the ANSI code page */
static WINAPI MMRESULT tt_acmFormatChooseA(CHOOSE<char> *a)
{
    CHOOSE<char> asnap{};
    if (MMRESULT r = check_and_snap(a, asnap)) return r;
    CHOOSE<WCHAR> w = {};
    w.cbStruct = sizeof w; w.fdwStyle = asnap.fdwStyle; w.hwndOwner = asnap.hwndOwner; w.pwfx = asnap.pwfx; w.cbwfx = asnap.cbwfx;
    w.fdwEnum = asnap.fdwEnum; w.pwfxEnum = asnap.pwfxEnum; w.hInstance = asnap.hInstance; w.lCustData = asnap.lCustData; w.pfnHook = asnap.pfnHook;
    std::string atitle_snap, atpl_snap;
    WCHAR *title = nullptr;
    if (asnap.pszTitle) {
        bool oom = false;
        if (!tt_peek_guest_astr(asnap.pszTitle, atitle_snap, false, &oom)) return oom ? NOMEM : INVALPARAM;
        if (atitle_snap.size() > (size_t)INT_MAX) return NOMEM;
        title = tt_acp2w(atitle_snap.c_str(), (int)atitle_snap.size());
        if (!title) return NOMEM;
    }
    /* pszTemplateName is read only with ENABLETEMPLATE: otherwise it may be garbage */
    const char *tname = nullptr;
    if ((asnap.fdwStyle & S_TEMPLATE) && !(asnap.fdwStyle & S_TEMPLATEHANDLE)) {
        if ((uintptr_t)asnap.pszTemplateName >= 0x10000u) {
            bool oom = false;
            if (!tt_peek_guest_astr(asnap.pszTemplateName, atpl_snap, false, &oom)) { free(title); return oom ? NOMEM : INVALPARAM; }
            tname = atpl_snap.c_str();
        } else {
            tname = asnap.pszTemplateName;
        }
    }
    tt::UnwindUndo title_undo(title, free);
    WCHAR name[1] = { 0 };
    w.pszTitle = title;
    if (asnap.pszName && asnap.cchName) { w.pszName = name; w.cchName = 1; }
    MMRESULT r = format_choose(&w, true, tname);
    title_undo.end();
    free(title);
    if (r) return r;
    if (!tt_mem_writable(a, sizeof *a)) return INVALPARAM;
    WCHAR tag[48], item[128];
    memcpy(tag, w.szTag, sizeof tag); tag[47] = 0;
    memcpy(item, w.szItem, sizeof item); item[127] = 0;
    w2a(tag, a->szTag, sizeof a->szTag);
    w2a(item, a->szItem, sizeof a->szItem);
    if (asnap.pszName && asnap.cchName && tt_probe_write_array(asnap.pszName, asnap.cchName, 1))
        w2a(name, asnap.pszName, asnap.cchName);
    return r;
}

/* after the checks: no filter driver, nothing to fill the dialog with (as on Windows) */
static MMRESULT filter_choose(DWORD fdwEnum, const void *pwfltrEnum)
{
    if (fdwEnum & ~0x10000u /* ACM_FILTERENUMF_DWFILTERTAG */) return INVALFLAG;
    if ((fdwEnum & 0x10000u) && (!pwfltrEnum || !tt_mem_readable(pwfltrEnum, 8))) return INVALPARAM;
    UI("msacm32", acmMetrics, MMRESULT (WINAPI *)(HANDLE, UINT, void *));
    DWORD n = 0;
    acmMetrics_(nullptr, 4 /* ACM_METRIC_COUNT_FILTERS */, &n);
    /* shortcut: the built-in drivers have no filters, so there is no filter dialog; write one once a driver offers filters */
    return n ? NOTSUPPORTED : NODRIVER;
}
static WINAPI MMRESULT tt_acmFilterChooseW(CHOOSE<WCHAR> *c)
{
    CHOOSE<WCHAR> snap{};
    if (MMRESULT r = check_and_snap(c, snap)) return r;
    return filter_choose(snap.fdwEnum, snap.pwfxEnum);
}
static WINAPI MMRESULT tt_acmFilterChooseA(CHOOSE<char> *a)
{
    CHOOSE<char> snap{};
    if (MMRESULT r = check_and_snap(a, snap)) return r;
    return filter_choose(snap.fdwEnum, snap.pwfxEnum);
}

TT_EXPORTS("msacm32", msacm32_choose, TT_X(acmFormatChooseW), TT_X(acmFormatChooseA), TT_X(acmFilterChooseW), TT_X(acmFilterChooseA))
