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
#include <climits>
#include <vector>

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
constexpr DWORD FE_NEEDS_REF = 0x10000 | 0x20000 | 0x40000 | 0x80000 | 0x100000 | 0x200000;   /* WFORMATTAG .. SUGGEST read pwfxEnum */
enum { ID_HELP = 9, ID_TAG = 101, ID_FORMAT = 102 };
enum : UINT { WM_INITDIALOG_ = 0x110, WM_COMMAND_ = 0x111, CB_ADDSTRING = 0x143, CB_GETCURSEL = 0x147, CB_RESETCONTENT = 0x14B,
              CB_SETCURSEL = 0x14E, CB_GETITEMDATA = 0x150, CB_SETITEMDATA = 0x151 };

struct Entry { WORD tag; std::vector<BYTE> wfx; WCHAR text[128]; };
struct Tag { WORD tag; WCHAR name[48]; };
struct State {
    CHOOSE<WCHAR> *c;
    std::vector<Entry> entries;
    std::vector<Tag> tags;
};

size_t wlen(const WCHAR *s) { size_t n = 0; while (s[n]) n++; return n; }
void wcopy(WCHAR *dst, const WCHAR *src, size_t cap) { size_t i = 0; for (; src[i] && i + 1 < cap; i++) dst[i] = src[i]; dst[i] = 0; }
void w2a(const WCHAR *w, char *out, size_t cap)
{
    if (cap > INT_MAX) cap = INT_MAX;
    int n = tt_utf16_to_acp(w, (int)wlen(w), out, (int)cap - 1);
    out[n > 0 ? n : 0] = 0;
}
LRESULT item_send(HWND d, int id, UINT m, WPARAM w, LPARAM l) { UI("user32", SendDlgItemMessageW, LRESULT (WINAPI *)(HWND, int, UINT, WPARAM, LPARAM)); return SendDlgItemMessageW_(d, id, m, w, l); }

BOOL WINAPI collect(HANDLE, void *p, DWORD_PTR inst, DWORD)
{
    auto *d = (FMTDETAILS *)p;
    auto *s = (State *)inst;
    WORD cb = 0;
    if (d->dwFormatTag != 1 /* PCM: no cbSize */) memcpy(&cb, (BYTE *)d->pwfx + 16, 2);
    size_t size = d->dwFormatTag == 1 ? 16 : 18 + (size_t)cb;
    Entry e{ (WORD)d->dwFormatTag, std::vector<BYTE>((BYTE *)d->pwfx, (BYTE *)d->pwfx + (size < d->cbwfx ? size : d->cbwfx)), {} };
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
    if (s.c->fdwEnum & FE_NEEDS_REF) {
        if (!s.c->pwfxEnum) return INVALPARAM;
        WORD tag, cb = 0;   /* the reference format's own size: PCMWAVEFORMAT has no cbSize */
        memcpy(&tag, s.c->pwfxEnum, 2);
        if (tag != 1) memcpy(&cb, (BYTE *)s.c->pwfxEnum + 16, 2);
        size_t n = tag == 1 ? 16 : 18 + (size_t)cb;
        memcpy(buf.data(), s.c->pwfxEnum, n < max ? n : max);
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
    return (s.c->fdwStyle & S_INIT) && s.c->cbwfx >= e.wfx.size() && !memcmp(s.c->pwfx, e.wfx.data(), e.wfx.size());
}

/* the format list of the selected tag; select the caller's format (INITTOWFXSTRUCT) or the first */
void fill_formats(HWND d, State &s)
{
    item_send(d, ID_FORMAT, CB_RESETCONTENT, 0, 0);
    LRESULT ti = item_send(d, ID_TAG, CB_GETCURSEL, 0, 0);
    if (ti < 0) return;
    /* item data comes from the control: an app template or hook may have put its own items there */
    size_t t = (size_t)item_send(d, ID_TAG, CB_GETITEMDATA, (WPARAM)ti, 0);
    if (t >= s.tags.size()) return;
    WORD tag = s.tags[t].tag;
    LRESULT sel = 0;
    for (size_t i = 0; i < s.entries.size(); i++) {
        if (s.entries[i].tag != tag) continue;
        LRESULT at = item_send(d, ID_FORMAT, CB_ADDSTRING, 0, (LPARAM)s.entries[i].text);
        item_send(d, ID_FORMAT, CB_SETITEMDATA, (WPARAM)at, (LPARAM)i);
        if (matches_init(s, s.entries[i])) sel = at;
    }
    item_send(d, ID_FORMAT, CB_SETCURSEL, (WPARAM)sel, 0);
}

void init(HWND d, State &s)
{
    UI("user32", SetWindowTextW, BOOL (WINAPI *)(HWND, const WCHAR *));
    UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int));
    UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
    WORD want = 1;   /* PCM, or the caller's tag */
    if ((s.c->fdwStyle & S_INIT) && s.c->cbwfx >= 2) memcpy(&want, s.c->pwfx, 2);
    LRESULT sel = 0;
    for (size_t i = 0; i < s.tags.size(); i++) {
        LRESULT at = item_send(d, ID_TAG, CB_ADDSTRING, 0, (LPARAM)s.tags[i].name);
        item_send(d, ID_TAG, CB_SETITEMDATA, (WPARAM)at, (LPARAM)i);
        if (s.tags[i].tag == want) sel = at;
    }
    item_send(d, ID_TAG, CB_SETCURSEL, (WPARAM)sel, 0);
    fill_formats(d, s);
    if (HWND h = GetDlgItem_(d, ID_HELP)) ShowWindow_(h, (s.c->fdwStyle & S_SHOWHELP) ? 5 /* SW_SHOW */ : 0 /* SW_HIDE */);
    if (s.c->pszTitle) SetWindowTextW_(d, s.c->pszTitle);   /* last: the dialog is complete once it carries its title */
}

/* OK: the selected format into pwfx, its names into the structure */
MMRESULT accept(HWND d, State &s)
{
    LRESULT fi = item_send(d, ID_FORMAT, CB_GETCURSEL, 0, 0);
    if (fi < 0) return CANCELED;
    size_t i = (size_t)item_send(d, ID_FORMAT, CB_GETITEMDATA, (WPARAM)fi, 0);
    if (i >= s.entries.size()) return NOTPOSSIBLE;   /* an item the dialog did not add (hook or app template) */
    const Entry &e = s.entries[i];
    if (s.c->cbwfx < e.wfx.size()) return NOTPOSSIBLE;
    memcpy(s.c->pwfx, e.wfx.data(), e.wfx.size());
    for (auto &t : s.tags) if (t.tag == e.tag) wcopy(s.c->szTag, t.name, 48);
    wcopy(s.c->szItem, e.text, 128);
    /* shortcut: named formats (the registry list behind CMB_CUSTOM) are not kept, the name is empty; add them if an app needs one */
    if (s.c->pszName && s.c->cchName) s.c->pszName[0] = 0;
    return NOERROR_;
}

void end_dialog(HWND d, INT_PTR r) { UI("user32", EndDialog, BOOL (WINAPI *)(HWND, INT_PTR)); EndDialog_(d, r); }

State *state_of(HWND d)
{
    UI("user32", GetPropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
    return (State *)GetPropW_(d, (const WCHAR *)u"tt_acmchoose");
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
        if (s->c->fdwStyle & S_HOOK) return s->c->pfnHook(d, msg, wp, s->c->lCustData);
        return TRUE;
    }
    if (!s) return FALSE;
    if (msg == 0x0002 /* WM_DESTROY */) {
        UI("user32", RemovePropW, HANDLE (WINAPI *)(HWND, const WCHAR *));
        RemovePropW_(d, (const WCHAR *)u"tt_acmchoose");
        return (s->c->fdwStyle & S_HOOK) && s->c->pfnHook(d, msg, wp, lp);
    }
    if ((s->c->fdwStyle & S_HOOK) && s->c->pfnHook(d, msg, wp, lp)) return TRUE;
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

/* checks shared by both choosers: the structure, the flags, the hook and the template */
MMRESULT check(const void *p, DWORD size)
{
    if (!p) return INVALPARAM;
    CHOOSE<char> c;   /* the A form: the fields read here sit before the strings in both */
    memcpy(&c, p, offsetof(CHOOSE<char>, szTag));
    if (c.cbStruct < size || !c.pwfx) return INVALPARAM;
    if (c.fdwStyle & ~(S_SHOWHELP | S_HOOK | S_TEMPLATE | S_TEMPLATEHANDLE | S_INIT | S_CONTEXTHELP)) return INVALFLAG;
    return NOERROR_;
}
template <class C> MMRESULT check_tail(const CHOOSE<C> *c)
{
    if ((c->fdwStyle & S_HOOK) && !c->pfnHook) return INVALPARAM;
    if ((c->fdwStyle & S_TEMPLATEHANDLE) && !c->hInstance) return INVALHANDLE;
    if ((c->fdwStyle & S_TEMPLATE) && !(c->fdwStyle & S_TEMPLATEHANDLE) && (!c->hInstance || !c->pszTemplateName)) return INVALHANDLE;
    return NOERROR_;
}

MMRESULT format_choose(CHOOSE<WCHAR> *c)
{
    UI("user32", DialogBoxIndirectParamW, INT_PTR (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
    UI("user32", DialogBoxParamW, INT_PTR (WINAPI *)(HINSTANCE, const WCHAR *, HWND, void *, LPARAM));
    UI("kernel32", GlobalLock, void *(WINAPI *)(HANDLE));
    UI("kernel32", GlobalUnlock, BOOL (WINAPI *)(HANDLE));
    State s{ c, {}, {} };
    if (MMRESULT r = list_formats(s)) return r;
    INT_PTR r;
    if (c->fdwStyle & S_TEMPLATEHANDLE) {
        /* hInstance holds a dialog template: a global memory handle, or (as comdlg32 accepts) the template
         * itself, e.g. a LockResource result or a static template at any DWORD alignment */
        const void *t = GlobalLock_((HANDLE)c->hInstance);
        bool locked = t;
        size_t w;
        if (!t && tt_peek_word((const size_t *)c->hInstance, &w)) t = c->hInstance;
        if (!t) return INVALHANDLE;
        r = DialogBoxIndirectParamW_(nullptr, t, c->hwndOwner, (void *)choose_proc, (LPARAM)&s);
        if (locked) GlobalUnlock_((HANDLE)c->hInstance);
    } else if (c->fdwStyle & S_TEMPLATE) {
        r = DialogBoxParamW_(c->hInstance, c->pszTemplateName, c->hwndOwner, (void *)choose_proc, (LPARAM)&s);
    } else {
        Tpl t;
        r = DialogBoxIndirectParamW_(nullptr, t.t.data(), c->hwndOwner, (void *)choose_proc, (LPARAM)&s);
    }
    if (r == -1) return (c->fdwStyle & (S_TEMPLATE | S_TEMPLATEHANDLE)) ? INVALHANDLE : ERROR_;
    return (MMRESULT)r;
}

bool is_int_res(const void *p) { return !((ULONG_PTR)p >> 16); }

}   // namespace

static WINAPI MMRESULT tt_acmFormatChooseW(CHOOSE<WCHAR> *c)
{
    if (MMRESULT r = check(c, sizeof *c)) return r;
    if (MMRESULT r = check_tail(c)) return r;
    return format_choose(c);
}

/* the W form on converted strings; the names come back in the ANSI code page */
static WINAPI MMRESULT tt_acmFormatChooseA(CHOOSE<char> *a)
{
    if (MMRESULT r = check(a, sizeof *a)) return r;
    if (MMRESULT r = check_tail(a)) return r;
    CHOOSE<WCHAR> w = {};
    w.cbStruct = sizeof w; w.fdwStyle = a->fdwStyle; w.hwndOwner = a->hwndOwner; w.pwfx = a->pwfx; w.cbwfx = a->cbwfx;
    w.fdwEnum = a->fdwEnum; w.pwfxEnum = a->pwfxEnum; w.hInstance = a->hInstance; w.lCustData = a->lCustData; w.pfnHook = a->pfnHook;
    WCHAR *title = a->pszTitle ? tt_acp2w(a->pszTitle, -1) : nullptr;
    /* pszTemplateName is read only with ENABLETEMPLATE: otherwise it may be garbage */
    const char *tname = (a->fdwStyle & S_TEMPLATE) && !(a->fdwStyle & S_TEMPLATEHANDLE) ? a->pszTemplateName : nullptr;
    bool int_tpl = is_int_res(tname);
    WCHAR *tpl = !int_tpl ? tt_acp2w(tname, -1) : nullptr;
    WCHAR name[1];
    MMRESULT r = NOMEM;
    if ((!a->pszTitle || title) && (int_tpl || tpl)) {
        w.pszTitle = title;
        w.pszTemplateName = int_tpl ? (const WCHAR *)tname : tpl;
        if (a->pszName && a->cchName) { w.pszName = name; w.cchName = 1; }
        r = format_choose(&w);
    }
    free(title); free(tpl);
    if (r) return r;
    w2a(w.szTag, a->szTag, sizeof a->szTag);
    w2a(w.szItem, a->szItem, sizeof a->szItem);
    if (a->pszName && a->cchName) w2a(name, a->pszName, a->cchName);
    return r;
}

/* after the checks: no filter driver, nothing to fill the dialog with (as on Windows) */
static MMRESULT filter_choose()
{
    UI("msacm32", acmMetrics, MMRESULT (WINAPI *)(HANDLE, UINT, void *));
    DWORD n = 0;
    acmMetrics_(nullptr, 4 /* ACM_METRIC_COUNT_FILTERS */, &n);
    /* shortcut: the built-in drivers have no filters, so there is no filter dialog; write one once a driver offers filters */
    return n ? NOTSUPPORTED : NODRIVER;
}
static WINAPI MMRESULT tt_acmFilterChooseW(CHOOSE<WCHAR> *c)
{
    if (MMRESULT r = check(c, sizeof *c)) return r;
    if (MMRESULT r = check_tail(c)) return r;
    return filter_choose();
}
static WINAPI MMRESULT tt_acmFilterChooseA(CHOOSE<char> *a)
{
    if (MMRESULT r = check(a, sizeof *a)) return r;
    if (MMRESULT r = check_tail(a)) return r;
    return filter_choose();
}

TT_EXPORTS("msacm32", msacm32_choose, TT_X(acmFormatChooseW), TT_X(acmFormatChooseA), TT_X(acmFilterChooseW), TT_X(acmFilterChooseA))
