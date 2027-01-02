/*
 * comdlg32's print dialogs: PrintDlg (with PD_PRINTSETUP the Print Setup dialog), PrintDlgEx and
 * PageSetupDlg, A and W; and the printer properties dialog DocumentProperties(DM_IN_PROMPT) shows.
 *
 * Titania's own Win32 dialogs (in-memory templates, Windows' control IDs: cmb4 printer, rad1-3 range,
 * edt1/edt2 pages, edt3 copies, chx1 print to file, chx2 collate, cmb2 paper, edt4-7 margins), so
 * they look and behave like the rest of the program's windows. PD_RETURNDEFAULT / PSD_RETURNDEFAULT
 * answer without a dialog. Hooks and custom templates are not supported (a FIXME, the dialog shows
 * without them). The printers, DEVMODEs and forms come from winspool.cpp.
 */
#include "print.h"
#include "ui.h"
#include "com.h"
#include "controls_ref.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sysv_lock.h"
#include "util/k32_alloc.h"
#include "util/sent_text.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <new>
#include <unordered_map>

void tt_comdlg_set_error(DWORD e);

namespace {

#if !TT_64
#pragma pack(push, 1)   /* commdlg.h packs these structures to 1 byte on 32-bit Windows */
#endif
struct PRINTDLG_ {
    DWORD lStructSize; HWND hwndOwner; HANDLE hDevMode, hDevNames; HDC hDC; DWORD Flags;
    WORD nFromPage, nToPage, nMinPage, nMaxPage, nCopies;
    HINSTANCE hInstance; LPARAM lCustData; void *lpfnPrintHook, *lpfnSetupHook; const void *lpPrintTemplateName, *lpSetupTemplateName;
    HANDLE hPrintTemplate, hSetupTemplate;
};
struct PRINTPAGERANGE_ { DWORD nFromPage, nToPage; };
struct PRINTDLGEX_ {
    DWORD lStructSize; HWND hwndOwner; HANDLE hDevMode, hDevNames; HDC hDC; DWORD Flags, Flags2, ExclusionFlags, nPageRanges, nMaxPageRanges;
    PRINTPAGERANGE_ *lpPageRanges; DWORD nMinPage, nMaxPage, nCopies; HINSTANCE hInstance; const void *lpPrintTemplateName; void *lpCallback;
    DWORD nPropertyPages; void **lphPropertyPages; DWORD nStartPage, dwResultAction;
};
struct PAGESETUPDLG_ {
    DWORD lStructSize; HWND hwndOwner; HANDLE hDevMode, hDevNames; DWORD Flags; POINT ptPaperSize; RECT rtMinMargin, rtMargin;
    HINSTANCE hInstance; LPARAM lCustData; void *lpfnPageSetupHook, *lpfnPagePaintHook; const void *lpPageSetupTemplateName; HANDLE hPageSetupTemplate;
};
#if !TT_64
#pragma pack(pop)
#endif
static_assert(sizeof(PRINTDLG_) == (TT_64 ? 120 : 66), "PRINTDLG");
static_assert(sizeof(PRINTDLGEX_) == (TT_64 ? 136 : 84), "PRINTDLGEX");
static_assert(sizeof(PAGESETUPDLG_) == (TT_64 ? 128 : 84), "PAGESETUPDLG");

enum : DWORD {
    PD_SELECTION = 0x1, PD_PAGENUMS = 0x2, PD_NOSELECTION = 0x4, PD_NOPAGENUMS = 0x8, PD_COLLATE = 0x10, PD_PRINTTOFILE = 0x20,
    PD_PRINTSETUP = 0x40, PD_RETURNDC = 0x100, PD_RETURNIC = 0x200, PD_RETURNDEFAULT = 0x400, PD_ENABLEPRINTHOOK = 0x1000,
    PD_ENABLESETUPHOOK = 0x2000, PD_ENABLEPRINTTEMPLATE = 0x4000, PD_ENABLESETUPTEMPLATE = 0x8000, PD_ENABLEPRINTTEMPLATEHANDLE = 0x10000,
    PD_ENABLESETUPTEMPLATEHANDLE = 0x20000, PD_USEDEVMODECOPIESANDCOLLATE = 0x40000, PD_DISABLEPRINTTOFILE = 0x80000,
    PD_HIDEPRINTTOFILE = 0x100000, PD_CURRENTPAGE = 0x400000, PD_NOCURRENTPAGE = 0x800000,
};
enum : DWORD {
    PSD_MINMARGINS = 0x1, PSD_MARGINS = 0x2, PSD_INTHOUSANDTHSOFINCHES = 0x4, PSD_INHUNDREDTHSOFMILLIMETERS = 0x8, PSD_DISABLEMARGINS = 0x10,
    PSD_DISABLEPRINTER = 0x20, PSD_DISABLEORIENTATION = 0x100, PSD_DISABLEPAPER = 0x200, PSD_RETURNDEFAULT = 0x400,
    PSD_ENABLEPAGESETUPHOOK = 0x2000, PSD_ENABLEPAGESETUPTEMPLATE = 0x8000, PSD_ENABLEPAGESETUPTEMPLATEHANDLE = 0x20000, PSD_ENABLEPAGEPAINTHOOK = 0x40000,
};
enum : DWORD {
    CDERR_STRUCTSIZE = 1, CDERR_INITIALIZATION = 2, CDERR_MEMALLOCFAILURE = 9, CDERR_NOHOOK = 0xB,
    PDERR_RETDEFFAILURE = 0x1003, PDERR_INITFAILURE = 0x1006, PDERR_CREATEICFAILURE = 0x100A, PDERR_PRINTERNOTFOUND = 0x100B,
};
#define E_INVALIDARG_ ((HRESULT)0x80070057)
#define E_HANDLE_ ((HRESULT)0x80070006)
#define E_OUTOFMEMORY_ ((HRESULT)0x8007000E)

/* control IDs (dlgs.h) */
enum { IDOK_ = 1, IDCANCEL_ = 2, psh2 = 0x401, chx1 = 0x410, chx2 = 0x411, chx3 = 0x412, rad1 = 0x420, rad2 = 0x421, rad3 = 0x422, rad4 = 0x423,
       stc11 = 0x44A, stc12 = 0x44B, stc13 = 0x44C, stc14 = 0x44D, cmb1 = 0x470, cmb2 = 0x471, cmb4 = 0x473,
       edt1 = 0x480, edt2 = 0x481, edt3 = 0x482, edt4 = 0x483, edt5 = 0x484, edt6 = 0x485, edt7 = 0x486 };

/* ---- calls into user32/kernel32/gdi32 */
LRESULT dlg_send(HWND d, int id, UINT m, WPARAM w, LPARAM l) { UI("user32", SendDlgItemMessageW, LRESULT (WINAPI *)(HWND, int, UINT, WPARAM, LPARAM)); return SendDlgItemMessageW_(d, id, m, w, l); }
void set_text(HWND d, int id, const tt_wstr &s) { UI("user32", SetDlgItemTextW, BOOL (WINAPI *)(HWND, int, const WCHAR *)); SetDlgItemTextW_(d, id, s.c_str()); }
tt_wstr get_text(HWND d, int id)
{
    UI("user32", GetDlgItemTextW, UINT (WINAPI *)(HWND, int, WCHAR *, int));
    WCHAR b[512] = {};
    if (GetDlgItemTextW_) GetDlgItemTextW_(d, id, b, 511);
    b[511] = 0;
    return b;
}
void set_check(HWND d, int id, bool on) { dlg_send(d, id, 0xF1 /* BM_SETCHECK */, on ? 1 : 0, 0); }
bool checked(HWND d, int id) { return dlg_send(d, id, 0xF0 /* BM_GETCHECK */, 0, 0) == 1; }
void enable(HWND d, int id, bool on)
{
    UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int));
    UI("user32", EnableWindow, BOOL (WINAPI *)(HWND, BOOL));
    if (HWND c = GetDlgItem_(d, id)) EnableWindow_(c, on);
}
void end_dialog(HWND d, INT_PTR r) { UI("user32", EndDialog, BOOL (WINAPI *)(HWND, INT_PTR)); EndDialog_(d, r); }
/* Private HWND -> dialog-state map so guest hooks may freely use DWLP_USER (H11O-3). */
pthread_mutex_t &print_state_mu()
{
    static pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    return m;
}
using PrintStateMap = std::unordered_map<HWND, tt::ctl_base *>;
static PrintStateMap *g_print_state_map = nullptr;
static WINAPI __attribute__((noinline, cold)) PrintStateMap *print_state_map_init()
{
    alignas(PrintStateMap) static unsigned char storage[sizeof(PrintStateMap)];
    static auto *mp = new (storage) PrintStateMap();
    __atomic_store_n(&g_print_state_map, mp, __ATOMIC_RELEASE);
    return mp;
}
PrintStateMap &print_state_map()
{
    PrintStateMap *mp = __atomic_load_n(&g_print_state_map, __ATOMIC_ACQUIRE);
    return __builtin_expect(mp != nullptr, 1) ? *mp : *print_state_map_init();
}
template <class T> void ctl_drop_user(void *p) { if (p) tt::ctl_release((T *)p); }
template <class T> struct UserPin {
    T *s;
    tt::UnwindUndo *u;
    ~UserPin() { if (s) { u->end(); tt::ctl_release(s); } }
};
bool has_user(HWND d)
{
    tt::SysvScopedLock g(print_state_mu());
    return print_state_map().count(d) != 0;
}
template <class T> bool attach_user(HWND d, T *s)
{
    tt::SysvScopedLock g(print_state_mu());
    auto &mp = print_state_map();
    if (mp.count(d) || !tt::try_hash_insert_probe(mp)) return false;
    __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
    mp.emplace(d, s);
    return true;
}
template <class T> T *retain_user(HWND d)
{
    tt::SysvScopedLock g(print_state_mu());
    auto &mp = print_state_map();
    auto it = mp.find(d);
    if (it == mp.end() || !it->second) return nullptr;
    auto *s = static_cast<T *>(it->second);
    __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
    return s;
}
template <class T> T *take_user(HWND d)
{
    tt::SysvScopedLock g(print_state_mu());
    auto &mp = print_state_map();
    auto it = mp.find(d);
    if (it == mp.end()) return nullptr;
    auto *p = static_cast<T *>(it->second);
    mp.erase(it);
    return p;
}
void warn(HWND d, const char16_t *text)
{
    UI("user32", MessageBoxW, int (WINAPI *)(HWND, const WCHAR *, const WCHAR *, UINT));
    MessageBoxW_(d, (const WCHAR *)text, (const WCHAR *)u"Print", 0x30 /* MB_ICONWARNING */);
}
HANDLE galloc(size_t n) { return tt_GlobalAlloc(0x42 /* GMEM_MOVEABLE | GMEM_ZEROINIT */, n); }
void *glock(HANDLE h) { return h ? tt_GlobalLock(h) : nullptr; }
void gunlock(HANDLE h) { tt_GlobalUnlock(h); }
void gfree(HANDLE h) { if (h) tt_GlobalFree(h); }
size_t gsize(HANDLE h) { return h ? tt_GlobalSize(h) : 0; }

tt_wstr wstr_of(const char16_t *s) { return tt_wstr((const WCHAR *)s); }
tt_wstr from_acp(const char *s) { tt::A16 w(s); return w.c_str() ? tt_wstr(w.c_str()) : tt_wstr(); }
std::string to_acp(const tt_wstr &s) { tt::A8 a(s.c_str()); return a.c_str() ? a.c_str() : ""; }
tt_wstr num(long v) { char b[24]; snprintf(b, sizeof(b), "%ld", v); return from_acp(b); }
bool parse_num(const tt_wstr &s, long *v)
{
    if (s.empty()) return false;
    long r = 0;
    for (WCHAR c : s) { if (c < '0' || c > '9') return false; r = r * 10 + (c - '0'); if (r > 0xFFFFFFF) return false; }
    *v = r;
    return true;
}

/* ---- the state a dialog edits */
struct choice {
    bool wide = true;
    tt_wstr printer;
    tt_devmodew dm;
    bool to_file = false;
};

/* the printer and DEVMODE the program's hDevNames / hDevMode name (the default printer otherwise) */
bool choice_from_handles(choice *c, HANDLE devmode, HANDLE devnames, bool wide)
{
    c->wide = wide;
    tt_wstr name;
    if (const WORD *dn = (const WORD *)glock(devnames)) {
        /* the offsets (in characters) and the strings must lie within the block; a bad one is ignored */
        size_t size = gsize(devnames), cs = wide ? sizeof(WCHAR) : 1;
        auto str = [&](WORD off, tt_wstr *out) {
            if (size < 4 * sizeof(WORD) || !off || (size_t)off * cs >= size) return false;
            size_t max = (size - (size_t)off * cs) / cs, k = 0;
            if (wide) { const WCHAR *t = (const WCHAR *)dn + off; while (k < max && t[k]) k++; if (k < max) out->assign(t, k); }
            else { const char *t = (const char *)dn + off; k = strnlen(t, max); if (k < max) *out = from_acp(std::string(t, k).c_str()); }
            return k < max;
        };
        tt_wstr out;
        if (str(dn[1], &name) && str(dn[2], &out)) c->to_file = out == wstr_of(u"FILE:");
        gunlock(devnames);
    }
    const void *in = glock(devmode);
    size_t in_size = gsize(devmode);
    /* dmSize + dmDriverExtra within the block (IsValidDevmode's rule), else the DEVMODE is ignored */
    if (in) {
        size_t at = wide ? sizeof(WCHAR) * 32 + 4 : 32 + 4;   /* dmSize, dmDriverExtra after dmDeviceName and the versions */
        bool valid = in_size >= at + 4;
        if (valid) { WORD sz, extra; memcpy(&sz, (const char *)in + at, 2); memcpy(&extra, (const char *)in + at + 2, 2); valid = sz >= at + 4 && (size_t)sz + extra <= in_size; }
        if (!valid) { gunlock(devmode); in = nullptr; }
    }
    if (name.empty() && in) {
        if (wide) { const WCHAR *n = (const WCHAR *)in; size_t k = 0; while (k < 32 && n[k]) k++; name.assign(n, k); }
        else { const char *n = (const char *)in; name = from_acp(std::string(n, strnlen(n, 32)).c_str()); }
    }
    tt_printer_desc d;
    if (name.empty() || !tt_printer_find(name.c_str(), &d)) d.name = tt_printer_default();
    c->printer = d.name;
    bool ok = tt_printer_devmode(c->printer.c_str(), in, wide, &c->dm);
    if (in) gunlock(devmode);
    return ok;
}
/* new hDevMode / hDevNames for the choice (the old ones freed); false: out of memory */
bool choice_to_handles(const choice &c, HANDLE *devmode, HANDLE *devnames)
{
    size_t dmn = c.wide ? sizeof(tt_devmodew) : sizeof(tt_devmodea);
    HANDLE hm = galloc(dmn);
    tt_printer_desc d;
    if (!tt_printer_find(c.printer.c_str(), &d)) d.name = c.printer, d.port = wstr_of(u"PORTPROMPT:");
    tt_wstr out = c.to_file ? wstr_of(u"FILE:") : d.port;
    tt_wstr drv = wstr_of(u"winspool");
    if (!d.name.empty()) {
        UI("kernel32", GetProfileStringW, DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD));
        UI("kernel32", WriteProfileStringW, BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *));
        WCHAR pbuf[16] = {};
        if (GetProfileStringW_ && WriteProfileStringW_ &&
            GetProfileStringW_((const WCHAR *)u"PrinterPorts", d.name.c_str(), (const WCHAR *)u"", pbuf, 16) == 0) {
            tt_wstr entry = drv + wstr_of(u",") + d.port + wstr_of(u",15,45");
            WriteProfileStringW_((const WCHAR *)u"PrinterPorts", d.name.c_str(), entry.c_str());
        }
    }
    size_t chars = 4 + drv.size() + 1 + d.name.size() + 1 + out.size() + 1;
    std::string a_drv, a_name, a_out;
    if (!c.wide) { a_drv = to_acp(drv); a_name = to_acp(d.name); a_out = to_acp(out); chars = 8 + a_drv.size() + 1 + a_name.size() + 1 + a_out.size() + 1; }
    HANDLE hn = galloc(c.wide ? chars * 2 : chars);
    if (!hm || !hn) { gfree(hm); gfree(hn); return false; }
    void *m = glock(hm);
    if (!m) { gfree(hm); gfree(hn); return false; }
    if (c.wide) memcpy(m, &c.dm, dmn); else { tt_devmodea a; tt_devmode_w_to_a(&c.dm, &a); memcpy(m, &a, dmn); }
    gunlock(hm);
    WORD *n = (WORD *)glock(hn);
    if (!n) { gfree(hm); gfree(hn); return false; }
    if (c.wide) {
        WCHAR *s = (WCHAR *)n;
        WORD o = 4;
        n[0] = o; memcpy(s + o, drv.c_str(), (drv.size() + 1) * 2); o += (WORD)(drv.size() + 1);
        n[1] = o; memcpy(s + o, d.name.c_str(), (d.name.size() + 1) * 2); o += (WORD)(d.name.size() + 1);
        n[2] = o; memcpy(s + o, out.c_str(), (out.size() + 1) * 2);
    } else {
        char *s = (char *)n;
        WORD o = 8;
        n[0] = o; memcpy(s + o, a_drv.c_str(), a_drv.size() + 1); o += (WORD)(a_drv.size() + 1);
        n[1] = o; memcpy(s + o, a_name.c_str(), a_name.size() + 1); o += (WORD)(a_name.size() + 1);
        n[2] = o; memcpy(s + o, a_out.c_str(), a_out.size() + 1);
    }
    n[3] = d.name == tt_printer_default() ? 1 /* DN_DEFAULTPRN */ : 0;
    gunlock(hn);
    if (*devmode && *devmode != hm) gfree(*devmode);
    if (*devnames && *devnames != hn) gfree(*devnames);
    *devmode = hm; *devnames = hn;
    return true;
}
HDC choice_dc(const choice &c, bool ic)
{
    if (c.wide) {
        UI("gdi32", CreateDCW, HDC (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const void *));
        UI("gdi32", CreateICW, HDC (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const void *));
        return (ic ? CreateICW_ : CreateDCW_)(nullptr, c.printer.c_str(), nullptr, &c.dm);
    }
    UI("gdi32", CreateDCA, HDC (WINAPI *)(const char *, const char *, const char *, const void *));
    UI("gdi32", CreateICA, HDC (WINAPI *)(const char *, const char *, const char *, const void *));
    tt_devmodea a; tt_devmode_w_to_a(&c.dm, &a);
    std::string n = to_acp(c.printer);
    return (ic ? CreateICA_ : CreateDCA_)(nullptr, n.c_str(), nullptr, &a);
}

/* ---- in-memory dialog templates */
enum : WORD { C_BUTTON = 0x80, C_EDIT = 0x81, C_STATIC = 0x82, C_COMBO = 0x85 };
enum : DWORD { TAB = 0x10000, GROUP = 0x20000, GROUPBOX = 7, RADIO = 9, CHECK = 3, DEFPUSH = 1, DROPLIST = 0x200003 /* CBS_DROPDOWNLIST | WS_VSCROLL */,
               EDIT = 0x800080 /* WS_BORDER | ES_AUTOHSCROLL */ };
struct tpl {
    std::vector<WORD> t;
    void w(const char16_t *s) { do t.push_back(*s); while (*s++); }
    tpl(const char16_t *title, short cx, short cy)
    {
        DWORD style = 0x80000000 | 0x00C00000 | 0x00080000 | 0x80 | 0x800 | 0x40;   /* WS_POPUP WS_CAPTION WS_SYSMENU DS_MODALFRAME DS_CENTER DS_SETFONT */
        t = { (WORD)style, (WORD)(style >> 16), 0, 0, 0, 0, 0, (WORD)cx, (WORD)cy, 0, 0 };
        w(title);
        t.push_back(8); w(u"MS Shell Dlg");
    }
    void item(DWORD style, short x, short y, short cx, short cy, WORD id, WORD cls, const char16_t *text)
    {
        while (t.size() & 1) t.push_back(0);
        style |= 0x50000000;   /* WS_CHILD | WS_VISIBLE */
        t.insert(t.end(), { (WORD)style, (WORD)(style >> 16), 0, 0, (WORD)x, (WORD)y, (WORD)cx, (WORD)cy, id, 0xFFFF, cls });
        w(text);
        t.push_back(0);
        t[4]++;
    }
};
INT_PTR run_dialog_raw(HWND owner, const void *tmpl, INT_PTR (WINAPI *proc)(HWND, UINT, WPARAM, LPARAM), void *state, bool wide = true)
{
    if (wide) {
        UI("user32", DialogBoxIndirectParamW, INT_PTR (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
        return DialogBoxIndirectParamW_(nullptr, tmpl, owner, (void *)proc, (LPARAM)state);
    }
    UI("user32", DialogBoxIndirectParamA, INT_PTR (WINAPI *)(HINSTANCE, const void *, HWND, void *, LPARAM));
    return DialogBoxIndirectParamA_(nullptr, tmpl, owner, (void *)proc, (LPARAM)state);
}
INT_PTR run_dialog_owned(HWND owner, tpl *t, INT_PTR (WINAPI *proc)(HWND, UINT, WPARAM, LPARAM), void *state, bool wide = true)
{
    if (!t) return -1;
    tt::UnwindUndo t_undo(t, [](void *p) { delete static_cast<tpl *>(p); });
    INT_PTR r = run_dialog_raw(owner, t->t.data(), proc, state, wide);
    t_undo.end();
    delete t;
    return r;
}
struct GlbUnlock {
    HANDLE h;
    tt::UnwindUndo *u;
    ~GlbUnlock() { if (u) u->end(); if (h) gunlock(h); }
};
const void *load_custom_template(HINSTANCE hinst, const void *name, HANDLE htmpl, bool by_name, bool by_handle, bool wide, HANDLE *unlock_out)
{
    *unlock_out = nullptr;
    if (by_handle && htmpl) {
        if (gsize(htmpl) >= 18 /* sizeof(DLGTEMPLATE) */) {
            void *p = glock(htmpl);
            if (p) { *unlock_out = htmpl; return p; }
        }
    }
    if (by_name && hinst && name) {
        typedef HANDLE (WINAPI *find_w_t)(HINSTANCE, const WCHAR *, const WCHAR *);
        typedef HANDLE (WINAPI *find_a_t)(HINSTANCE, const char *, const char *);
        typedef HANDLE (WINAPI *load_t)(HINSTANCE, HANDLE);
        typedef void *(WINAPI *lock_t)(HANDLE);
        HANDLE hrsrc = nullptr;
        if (wide) {
            UI("kernel32", FindResourceW, find_w_t);
            if (FindResourceW_) hrsrc = FindResourceW_(hinst, (const WCHAR *)name, (const WCHAR *)(ULONG_PTR)5 /* RT_DIALOG */);
        } else {
            UI("kernel32", FindResourceA, find_a_t);
            if (FindResourceA_) hrsrc = FindResourceA_(hinst, (const char *)name, (const char *)(ULONG_PTR)5 /* RT_DIALOG */);
        }
        if (hrsrc) {
            UI("kernel32", LoadResource, load_t);
            UI("kernel32", LockResource, lock_t);
            HANDLE hglob = LoadResource_ ? LoadResource_(hinst, hrsrc) : nullptr;
            if (hglob && LockResource_) return LockResource_(hglob);
        }
    }
    return nullptr;
}

static LRESULT dlg_send_wstr(HWND d, int id, UINT m, WPARAM w, const WCHAR *s)
{
    if (!s) return dlg_send(d, id, m, w, 0);
    size_t len = 0;
    while (s[len]) len++;
    size_t bytes = 0;
    if (!tt::checked_mul(len + 1u, sizeof(WCHAR), &bytes)) return 0;
    WCHAR *g = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!g) return 0;
    tt::UnwindUndo u(g, tt_heap_free);
    memcpy(g, s, bytes);
    LRESULT r = dlg_send(d, id, m, w, (LPARAM)g);
    u.end();
    tt_heap_free(g);
    return r;
}

/* ---- the paper / orientation part (properties, print setup, page setup) */
void fill_papers(HWND d, const tt_devmodew &dm)
{
    dlg_send(d, cmb2, 0x14B /* CB_RESETCONTENT */, 0, 0);
    int n; const tt_form *f = tt_forms(&n);
    int sel = -1;
    for (int i = 0; i < n; i++) {
        LRESULT k = dlg_send_wstr(d, cmb2, 0x143 /* CB_ADDSTRING */, 0, (const WCHAR *)f[i].name);
        dlg_send(d, cmb2, 0x151 /* CB_SETITEMDATA */, (WPARAM)k, f[i].id);
        if (f[i].id == dm.dmPaperSize) sel = (int)k;
    }
    if (sel >= 0) dlg_send(d, cmb2, 0x14E /* CB_SETCURSEL */, (WPARAM)sel, 0);
    set_check(d, rad1, dm.dmOrientation != 2);
    set_check(d, rad2, dm.dmOrientation == 2);
}
void read_papers(HWND d, tt_devmodew *dm)
{
    LRESULT k = dlg_send(d, cmb2, 0x147 /* CB_GETCURSEL */, 0, 0);
    if (k >= 0) {
        int id = (int)dlg_send(d, cmb2, 0x150 /* CB_GETITEMDATA */, (WPARAM)k, 0);
        if (const tt_form *f = tt_form_by_id(id)) {
            dm->dmPaperSize = (short)id; dm->dmFields |= 0x2 | 0x10000;
            dm->dmFields &= ~(DWORD)(0x4 | 0x8);
            memset(dm->dmFormName, 0, sizeof(dm->dmFormName));
            for (int i = 0; i < 31 && f->name[i]; i++) dm->dmFormName[i] = f->name[i];
        }
    }
    dm->dmOrientation = checked(d, rad2) ? 2 : 1;
}
void fill_printers(HWND d, int id, const tt_wstr &cur)
{
    dlg_send(d, id, 0x14B, 0, 0);
    int sel = 0, i = 0;
    for (const tt_printer_desc &p : tt_printers()) {
        dlg_send_wstr(d, id, 0x143, 0, p.name.c_str());
        if (p.name == cur) sel = i;
        i++;
    }
    dlg_send(d, id, 0x14E, (WPARAM)sel, 0);
}
tt_wstr selected_printer(HWND d, int id)
{
    LRESULT k = dlg_send(d, id, 0x147, 0, 0);
    if (k < 0) return tt_wstr();
    tt::ItemText t([&](UINT m, WPARAM w, LPARAM l) { return dlg_send(d, id, m, w, l); }, 0x148 /* CB_GETLBTEXT */, (WPARAM)k, true, 1024);
    return t.data ? tt_wstr((const WCHAR *)t.data) : tt_wstr();
}

/* ---- the printer properties dialog */
struct props_state : tt::ctl_base {
    tt_devmodew dm = {};
};
INT_PTR WINAPI props_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x110 /* WM_INITDIALOG */) {
        if (has_user(d)) return FALSE;
        props_state *s = (props_state *)lp;
        if (!s || !attach_user(d, s)) {
            tt_comdlg_set_error(CDERR_MEMALLOCFAILURE);
            end_dialog(d, -1);
            return FALSE;
        }
        __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
        tt::UnwindUndo s_undo(s, ctl_drop_user<props_state>);
        UserPin<props_state> pin{ s, &s_undo };
        fill_papers(d, s->dm);
        if (s->dead) return FALSE;
        set_check(d, chx1, s->dm.dmColor != 1);
        return TRUE;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        props_state *s = take_user<props_state>(d);
        if (s) { s->dead = true; tt::ctl_release(s); }
        return FALSE;
    }
    if (msg == 0x111 /* WM_COMMAND */) {
        props_state *s = retain_user<props_state>(d);
        tt::UnwindUndo s_undo(s, ctl_drop_user<props_state>);
        UserPin<props_state> pin{ s, &s_undo };
        WORD id = (WORD)wp;
        if (id == IDOK_ && s && !s->dead) { read_papers(d, &s->dm); s->dm.dmColor = checked(d, chx1) ? 2 : 1; s->dm.dmFields |= 0x800 | 0x1; }
        if (id == IDOK_ || id == IDCANCEL_) { end_dialog(d, id); return TRUE; }
    }
    return FALSE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("comdlg32", dlgproc_props, (void *)props_proc)

}   /* namespace */

int tt_printer_properties_dialog(HWND owner, tt_devmodew *dm)
{
    tpl *t = nullptr;
    {
        tt_wstr title = tt_wstr(dm->dmDeviceName) + wstr_of(u" Document Properties");
        std::u16string t16((const char16_t *)title.c_str());
        t = new (std::nothrow) tpl(t16.c_str(), 230, 96);
    }
    if (!t) return IDCANCEL_;
    t->item(GROUPBOX, 6, 4, 140, 34, 0xFFFF, C_BUTTON, u"Paper");
    t->item(0, 12, 20, 24, 8, 0xFFFF, C_STATIC, u"Si&ze:");
    t->item(DROPLIST | TAB, 38, 18, 102, 120, cmb2, C_COMBO, u"");
    t->item(GROUPBOX, 152, 4, 72, 34, 0xFFFF, C_BUTTON, u"Orientation");
    t->item(RADIO | TAB | GROUP, 158, 14, 62, 10, rad1, C_BUTTON, u"P&ortrait");
    t->item(RADIO, 158, 25, 62, 10, rad2, C_BUTTON, u"L&andscape");
    t->item(CHECK | TAB | GROUP, 8, 46, 100, 10, chx1, C_BUTTON, u"&Color");
    t->item(DEFPUSH | TAB | GROUP, 116, 76, 50, 14, IDOK_, C_BUTTON, u"OK");
    t->item(TAB, 174, 76, 50, 14, IDCANCEL_, C_BUTTON, u"Cancel");
    props_state *s = new (std::nothrow) props_state();
    if (!s) { delete t; return IDCANCEL_; }
    tt::UnwindUndo s_undo(s, ctl_drop_user<props_state>);
    UserPin<props_state> own{ s, &s_undo };
    s->dm = *dm;
    INT_PTR r = run_dialog_owned(owner, t, props_proc, s);
    if (r == IDOK_) *dm = s->dm;
    return r == IDOK_ ? IDOK_ : IDCANCEL_;
}

namespace {

/* ---- the Print dialog (PrintDlg and PrintDlgEx) */
typedef UINT_PTR (WINAPI *comdlg_hook_t)(HWND, UINT, WPARAM, LPARAM);
UINT_PTR call_print_hook(comdlg_hook_t fn, HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    if (!fn || !tt_code_callable((const void *)fn)) return 0;
    tt::AppCall app;
    return fn(d, msg, wp, lp);
}
struct print_state : tt::ctl_base {
    choice c;
    bool ex = false;
    DWORD flags = 0;
    DWORD min_page = 1, max_page = 1;
    WORD from = 1, to = 1;                        /* PrintDlg */
    std::vector<PRINTPAGERANGE_> ranges; DWORD max_ranges = 0;   /* PrintDlgEx */
    long copies = 1; bool collate = false;
    comdlg_hook_t hook = nullptr;
    void *hook_lparam = nullptr;
    void *callback = nullptr;                     /* IPrintDialogCallback* (AddRef'd by print_dlg_ex) */
};
template <typename Fn>
bool peek_com_slot(void *obj, size_t slot, Fn *fn_out)
{
    void *vt = nullptr, *fn = nullptr;
    if (!obj || !tt_peek_ptr(obj, &vt) || !vt ||
        !tt_peek_ptr((const uint8_t *)vt + slot * sizeof(void *), &fn) || !tt_code_callable(fn))
        return false;
    *fn_out = (Fn)fn;
    return true;
}
void call_print_cb_initdone(void *cb)
{
    typedef HRESULT (WINAPI *fn_t)(void *);
    fn_t fn = nullptr;
    if (!cb || !tt_probe_com_slots(cb, { 3 }, true) || !peek_com_slot(cb, 3, &fn)) return;
    tt::AppCall app;
    fn(cb);
}
void call_print_cb_selchange(void *cb)
{
    typedef HRESULT (WINAPI *fn_t)(void *);
    fn_t fn = nullptr;
    if (!cb || !tt_probe_com_slots(cb, { 4 }, true) || !peek_com_slot(cb, 4, &fn)) return;
    tt::AppCall app;
    fn(cb);
}
bool call_print_cb_handlemsg(void *cb, HWND d, UINT msg, WPARAM wp, LPARAM lp, LRESULT *res)
{
    typedef HRESULT (WINAPI *fn_t)(void *, HWND, UINT, WPARAM, LPARAM, LRESULT *);
    fn_t fn = nullptr;
    if (!cb || !tt_probe_com_slots(cb, { 5 }, true) || !peek_com_slot(cb, 5, &fn)) return false;
    LRESULT r = 0;
    HRESULT hr = S_FALSE;
    { tt::AppCall app; hr = fn(cb, d, msg, wp, lp, &r); }
    if (res) *res = r;
    return hr == S_OK;
}

void show_printer_info(HWND d, const tt_wstr &name)
{
    tt_printer_desc p;
    if (!tt_printer_find(name.c_str(), &p)) return;
    set_text(d, stc12, p.status & 0x1 ? wstr_of(u"Paused") : p.status & 0x400 ? wstr_of(u"Printing") : wstr_of(u"Ready"));
    set_text(d, stc11, p.driver);
    set_text(d, stc14, p.port);
    set_text(d, stc13, p.comment);
}
tt_wstr ranges_text(const std::vector<PRINTPAGERANGE_> &r)
{
    tt_wstr s;
    for (const PRINTPAGERANGE_ &x : r) {
        if (!s.empty()) s += wstr_of(u",");
        s += num((long)x.nFromPage);
        if (x.nToPage != x.nFromPage) { s += wstr_of(u"-"); s += num((long)x.nToPage); }
    }
    return s;
}
/* "1-3, 5": false when malformed, out of [min, max] or more than max_ranges */
bool parse_ranges(const tt_wstr &text, DWORD min, DWORD max, DWORD max_ranges, std::vector<PRINTPAGERANGE_> *out)
{
    out->clear();
    tt_wstr s;
    for (WCHAR c : text) if (c != ' ') s += c;
    size_t i = 0;
    while (i < s.size()) {
        size_t e = s.find(',', i); if (e == tt_wstr::npos) e = s.size();
        tt_wstr part = s.substr(i, e - i);
        size_t dash = part.find('-');
        long a, b;
        if (dash == tt_wstr::npos) { if (!parse_num(part, &a)) return false; b = a; }
        else if (!parse_num(part.substr(0, dash), &a) || !parse_num(part.substr(dash + 1), &b)) return false;
        if (a > b || (DWORD)a < min || (DWORD)b > max) return false;
        out->push_back({ (DWORD)a, (DWORD)b });
        i = e + 1;
    }
    return !out->empty() && out->size() <= max_ranges;
}
INT_PTR WINAPI print_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x110) {
        if (has_user(d)) return FALSE;
        print_state *s = (print_state *)lp;
        if (!s || !attach_user(d, s)) {
            tt_comdlg_set_error(CDERR_MEMALLOCFAILURE);
            end_dialog(d, -1);
            return FALSE;
        }
        __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
        tt::UnwindUndo s_undo(s, ctl_drop_user<print_state>);
        UserPin<print_state> pin{ s, &s_undo };
        fill_printers(d, cmb4, s->c.printer);
        if (s->dead) return FALSE;
        show_printer_info(d, s->c.printer);
        if (s->dead) return FALSE;
        DWORD f = s->flags;
        set_check(d, rad1, !(f & (PD_SELECTION | PD_PAGENUMS | PD_CURRENTPAGE)));
        set_check(d, rad2, f & PD_SELECTION);
        set_check(d, rad3, f & PD_PAGENUMS);
        set_check(d, rad4, f & PD_CURRENTPAGE);
        enable(d, rad2, !(f & PD_NOSELECTION));
        enable(d, rad3, !(f & PD_NOPAGENUMS));
        enable(d, rad4, s->ex && !(f & PD_NOCURRENTPAGE));
        if (s->ex) set_text(d, edt1, ranges_text(s->ranges));
        else { set_text(d, edt1, num(s->from)); set_text(d, edt2, num(s->to)); }
        enable(d, edt1, !(f & PD_NOPAGENUMS)); enable(d, edt2, !(f & PD_NOPAGENUMS));
        set_text(d, edt3, num(s->copies));
        set_check(d, chx2, s->collate);
        set_check(d, chx1, s->c.to_file || (f & PD_PRINTTOFILE));
        enable(d, chx1, !(f & PD_DISABLEPRINTTOFILE));
        if (f & PD_HIDEPRINTTOFILE) {
            UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int));
            UI("user32", ShowWindow, BOOL (WINAPI *)(HWND, int));
            if (HWND c = GetDlgItem_(d, chx1)) ShowWindow_(c, 0);
        }
        if (!s->dead && s->hook) {
            UINT_PTR hr = call_print_hook(s->hook, d, 0x110, wp, (LPARAM)s->hook_lparam);
            if (hr) return (INT_PTR)hr;
        }
        if (!s->dead && s->callback) {
            call_print_cb_initdone(s->callback);
            LRESULT cb_res = 0;
            if (!s->dead && call_print_cb_handlemsg(s->callback, d, 0x110, wp, (LPARAM)s->hook_lparam, &cb_res))
                return (INT_PTR)cb_res;
        }
        return TRUE;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        print_state *s = take_user<print_state>(d);
        if (s) {
            tt::UnwindUndo drop_undo(s, ctl_drop_user<print_state>);
            UserPin<print_state> drop{ s, &drop_undo };
            s->dead = true;
            if (s->hook) call_print_hook(s->hook, d, msg, wp, lp);
        }
        return FALSE;
    }
    print_state *s = retain_user<print_state>(d);
    if (!s) return FALSE;
    tt::UnwindUndo s_undo(s, ctl_drop_user<print_state>);
    UserPin<print_state> pin{ s, &s_undo };
    if (!s->dead && s->hook) {
        UINT_PTR hr = call_print_hook(s->hook, d, msg, wp, lp);
        if (hr) return (INT_PTR)hr;
    }
    if (!s->dead && s->callback) {
        LRESULT cb_res = 0;
        if (call_print_cb_handlemsg(s->callback, d, msg, wp, lp, &cb_res))
            return (INT_PTR)cb_res;
    }
    if (msg != 0x111) return FALSE;
    if (s->dead) return FALSE;
    WORD id = (WORD)wp, code = (WORD)(wp >> 16);
    if (id == cmb4 && code == 1 /* CBN_SELCHANGE */) {
        tt_wstr p = selected_printer(d, cmb4);
        tt_devmodew dm;
        if (!p.empty() && tt_printer_devmode(p.c_str(), nullptr, true, &dm)) { s->c.printer = p; s->c.dm = dm; show_printer_info(d, p); }
        if (!s->dead && s->callback) call_print_cb_selchange(s->callback);
        return TRUE;
    }
    if (id == psh2) { tt_printer_properties_dialog(d, &s->c.dm); return TRUE; }
    if ((id == edt1 || id == edt2) && code == 0x100 /* EN_SETFOCUS */) { set_check(d, rad1, false); set_check(d, rad2, false); set_check(d, rad4, false); set_check(d, rad3, true); return TRUE; }
    if (id == IDCANCEL_) { end_dialog(d, IDCANCEL_); return TRUE; }
    if (id != IDOK_) return FALSE;
    long copies;
    if (!parse_num(get_text(d, edt3), &copies) || copies < 1 || copies > 9999) { warn(d, u"The number of copies must be between 1 and 9999."); return TRUE; }
    DWORD range = checked(d, rad2) ? PD_SELECTION : checked(d, rad3) ? PD_PAGENUMS : checked(d, rad4) ? PD_CURRENTPAGE : (DWORD)0;
    if (range == PD_PAGENUMS) {
        if (s->ex) {
            std::vector<PRINTPAGERANGE_> r;
            if (!parse_ranges(get_text(d, edt1), s->min_page, s->max_page, s->max_ranges, &r)) { warn(d, u"Enter page numbers and/or page ranges separated by commas, within the document's pages."); return TRUE; }
            s->ranges = r;
        } else {
            long a, b;
            if (!parse_num(get_text(d, edt1), &a) || !parse_num(get_text(d, edt2), &b) || a > b || (DWORD)a < s->min_page || (DWORD)b > s->max_page) {
                warn(d, u"This value is not in the range of the document's pages."); return TRUE;
            }
            s->from = (WORD)a; s->to = (WORD)b;
        }
    }
    s->flags = (s->flags & ~(DWORD)(PD_SELECTION | PD_PAGENUMS | PD_CURRENTPAGE | PD_PRINTTOFILE | PD_COLLATE)) | range;
    s->c.to_file = checked(d, chx1);
    if (s->c.to_file) s->flags |= PD_PRINTTOFILE;
    s->copies = copies; s->collate = checked(d, chx2);
    end_dialog(d, IDOK_);
    return TRUE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("comdlg32", dlgproc_print, (void *)print_proc)
tpl *print_template(bool ex)
{
    tpl *t = new (std::nothrow) tpl(u"Print", 280, 186);
    if (!t) return nullptr;
    t->item(GROUPBOX, 8, 4, 264, 88, 0xFFFF, C_BUTTON, u"Printer");
    t->item(0, 16, 20, 36, 8, 0xFFFF, C_STATIC, u"&Name:");
    t->item(DROPLIST | TAB | GROUP, 52, 18, 152, 152, cmb4, C_COMBO, u"");
    t->item(TAB, 212, 17, 56, 14, psh2, C_BUTTON, u"P&roperties...");
    t->item(0, 16, 38, 36, 8, 0xFFFF, C_STATIC, u"Status:"); t->item(0x80, 60, 38, 140, 8, stc12, C_STATIC, u"");
    t->item(0, 16, 50, 36, 8, 0xFFFF, C_STATIC, u"Type:"); t->item(0x80, 60, 50, 140, 8, stc11, C_STATIC, u"");
    t->item(0, 16, 62, 36, 8, 0xFFFF, C_STATIC, u"Where:"); t->item(0x80, 60, 62, 140, 8, stc14, C_STATIC, u"");
    t->item(0, 16, 74, 36, 8, 0xFFFF, C_STATIC, u"Comment:"); t->item(0x80, 60, 74, 140, 8, stc13, C_STATIC, u"");
    t->item(CHECK | TAB, 208, 74, 60, 10, chx1, C_BUTTON, u"Print to fi&le");
    t->item(GROUPBOX, 8, 96, 152, 66, 0xFFFF, C_BUTTON, u"Page range");
    t->item(RADIO | TAB | GROUP, 16, 108, 60, 10, rad1, C_BUTTON, u"&All");
    t->item(RADIO, 16, 120, 60, 10, rad4, C_BUTTON, u"Curr&ent page");
    t->item(RADIO, 16, 132, 38, 10, rad3, C_BUTTON, u"Pa&ges:");
    if (ex) t->item(EDIT | TAB, 56, 131, 96, 12, edt1, C_EDIT, u"");
    else {
        t->item(EDIT | TAB, 56, 131, 30, 12, edt1, C_EDIT, u"");
        t->item(0, 90, 133, 12, 8, 0xFFFF, C_STATIC, u"to");
        t->item(EDIT | TAB, 104, 131, 30, 12, edt2, C_EDIT, u"");
    }
    t->item(RADIO, 16, 146, 60, 10, rad2, C_BUTTON, u"&Selection");
    t->item(GROUPBOX, 166, 96, 106, 66, 0xFFFF, C_BUTTON, u"Copies");
    t->item(0, 174, 110, 60, 8, 0xFFFF, C_STATIC, u"Number of &copies:");
    t->item(EDIT | TAB | GROUP | 0x2000 /* ES_NUMBER */, 236, 108, 28, 12, edt3, C_EDIT, u"");
    t->item(CHECK | TAB, 174, 130, 60, 10, chx2, C_BUTTON, u"C&ollate");
    t->item(DEFPUSH | TAB | GROUP, 164, 168, 50, 14, IDOK_, C_BUTTON, ex ? u"&Print" : u"OK");
    t->item(TAB, 222, 168, 50, 14, IDCANCEL_, C_BUTTON, u"Cancel");
    return t;
}

/* ---- Print Setup (PD_PRINTSETUP) and Page Setup */
struct setup_state : tt::ctl_base {
    choice c;
    bool page = false, metric = true;
    DWORD flags = 0;
    RECT margin = {};   /* page setup, in the units of 'metric' (1/100 mm, 1/1000 in) */
    comdlg_hook_t hook = nullptr;
    void *hook_lparam = nullptr;
    comdlg_hook_t paint_hook = nullptr;
};
tt_wstr margin_text(long v, bool metric)
{
    /* millimetres with one decimal, inches with two */
    char b[32];
    if (metric) snprintf(b, sizeof(b), "%ld.%ld", v / 100, (v % 100) / 10);
    else snprintf(b, sizeof(b), "%ld.%02ld", v / 1000, (v % 1000) / 10);
    return from_acp(b);
}
bool parse_margin(const tt_wstr &s, bool metric, LONG *out)
{
    long whole = 0, frac = 0, scale = 1; bool dot = false, any = false;
    for (WCHAR c : s) {
        if (c == '.' || c == ',') { if (dot) return false; dot = true; continue; }
        if (c < '0' || c > '9') return false;
        any = true;
        if (!dot) { whole = whole * 10 + (c - '0'); if (whole > 100000) return false; }
        else if (scale < 1000) { frac = frac * 10 + (c - '0'); scale *= 10; }
    }
    if (!any) return false;
    long unit = metric ? 100 : 1000;
    *out = (LONG)(whole * unit + frac * unit / scale);
    return true;
}
INT_PTR WINAPI setup_proc(HWND d, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x110) {
        if (has_user(d)) return FALSE;
        setup_state *s = (setup_state *)lp;
        if (!s || !attach_user(d, s)) {
            tt_comdlg_set_error(CDERR_MEMALLOCFAILURE);
            end_dialog(d, -1);
            return FALSE;
        }
        __atomic_add_fetch(&s->refs, 1u, __ATOMIC_RELAXED);
        tt::UnwindUndo s_undo(s, ctl_drop_user<setup_state>);
        UserPin<setup_state> pin{ s, &s_undo };
        fill_printers(d, cmb1, s->c.printer);
        if (s->dead) return FALSE;
        fill_papers(d, s->c.dm);
        if (s->dead) return FALSE;
        if (s->page) {
            set_text(d, edt4, margin_text(s->margin.left, s->metric)); set_text(d, edt5, margin_text(s->margin.top, s->metric));
            set_text(d, edt6, margin_text(s->margin.right, s->metric)); set_text(d, edt7, margin_text(s->margin.bottom, s->metric));
            for (int id : { edt4, edt5, edt6, edt7 }) enable(d, id, !(s->flags & PSD_DISABLEMARGINS));
            enable(d, rad1, !(s->flags & PSD_DISABLEORIENTATION)); enable(d, rad2, !(s->flags & PSD_DISABLEORIENTATION));
            enable(d, cmb2, !(s->flags & PSD_DISABLEPAPER));
            enable(d, cmb1, !(s->flags & PSD_DISABLEPRINTER));
        }
        if (!s->dead && s->paint_hook) {
            WPARAM pwp = (WPARAM)(((DWORD)(WORD)(s->c.dm.dmOrientation == 2 ? 2 : 1) << 16) | 1u);
            UINT_PTR pr_ret = call_print_hook(s->paint_hook, d, 0x0400 /* WM_PSD_PAGESETUPDLG */, pwp, (LPARAM)s->hook_lparam);
            if (!s->dead && !pr_ret) {
                RECT pr = { 0, 0, 100, 140 };
                call_print_hook(s->paint_hook, d, 0x0401 /* WM_PSD_FULLPAGERECT */, 0, (LPARAM)&pr);
            }
        }
        if (!s->dead && s->hook) {
            UINT_PTR hr = call_print_hook(s->hook, d, 0x110, wp, (LPARAM)s->hook_lparam);
            if (hr) return (INT_PTR)hr;
        }
        return TRUE;
    }
    if (msg == 0x0082 /* WM_NCDESTROY */) {
        setup_state *s = take_user<setup_state>(d);
        if (s) {
            tt::UnwindUndo drop_undo(s, ctl_drop_user<setup_state>);
            UserPin<setup_state> drop{ s, &drop_undo };
            s->dead = true;
            if (s->hook) call_print_hook(s->hook, d, msg, wp, lp);
        }
        return FALSE;
    }
    setup_state *s = retain_user<setup_state>(d);
    if (!s) return FALSE;
    tt::UnwindUndo s_undo(s, ctl_drop_user<setup_state>);
    UserPin<setup_state> pin{ s, &s_undo };
    if (!s->dead && s->hook) {
        UINT_PTR hr = call_print_hook(s->hook, d, msg, wp, lp);
        if (hr) return (INT_PTR)hr;
    }
    if (msg != 0x111) return FALSE;
    if (s->dead) return FALSE;
    WORD id = (WORD)wp, code = (WORD)(wp >> 16);
    if (id == cmb1 && code == 1) {
        tt_wstr p = selected_printer(d, cmb1);
        tt_devmodew dm;
        tt::GuestScratch<tt_devmodew> in_dm;
        if (in_dm) *in_dm.get() = s->c.dm;
        if (!p.empty() && in_dm && tt_printer_devmode(p.c_str(), in_dm.get(), true, &dm)) { s->c.printer = p; s->c.dm = dm; fill_papers(d, dm); }
        return TRUE;
    }
    if (id == psh2) { read_papers(d, &s->c.dm); tt_printer_properties_dialog(d, &s->c.dm); fill_papers(d, s->c.dm); return TRUE; }
    if (id == IDCANCEL_) { end_dialog(d, IDCANCEL_); return TRUE; }
    if (id != IDOK_) return FALSE;
    if (s->page) {
        RECT m;
        if (!parse_margin(get_text(d, edt4), s->metric, &m.left) || !parse_margin(get_text(d, edt5), s->metric, &m.top) ||
            !parse_margin(get_text(d, edt6), s->metric, &m.right) || !parse_margin(get_text(d, edt7), s->metric, &m.bottom)) {
            warn(d, u"The margins are not valid numbers."); return TRUE;
        }
        s->margin = m;
    }
    read_papers(d, &s->c.dm);
    end_dialog(d, IDOK_);
    return TRUE;
}
/* this dialog's procedure as a program reads it (DWLP_DLGPROC): a thunk in the owning DLL's image */
TT_IMAGE_PROCS("comdlg32", dlgproc_setup, (void *)setup_proc)
tpl *setup_template(bool page, bool metric)
{
    tpl *t = new (std::nothrow) tpl(page ? u"Page Setup" : u"Print Setup", 280, page ? 170 : 118);
    if (!t) return nullptr;
    short y = 4;
    t->item(GROUPBOX, 8, y, 264, 34, 0xFFFF, C_BUTTON, u"Printer");
    t->item(0, 16, y + 16, 30, 8, 0xFFFF, C_STATIC, u"&Name:");
    t->item(DROPLIST | TAB | GROUP, 48, y + 14, 156, 152, cmb1, C_COMBO, u"");
    t->item(TAB, 212, y + 13, 54, 14, psh2, C_BUTTON, u"P&roperties...");
    y += 40;
    t->item(GROUPBOX, 8, y, 180, 36, 0xFFFF, C_BUTTON, u"Paper");
    t->item(0, 16, y + 16, 24, 8, 0xFFFF, C_STATIC, u"Si&ze:");
    t->item(DROPLIST | TAB | GROUP, 42, y + 14, 140, 120, cmb2, C_COMBO, u"");
    t->item(GROUPBOX, 196, y, 76, 36, 0xFFFF, C_BUTTON, u"Orientation");
    t->item(RADIO | TAB | GROUP, 204, y + 11, 64, 10, rad1, C_BUTTON, u"P&ortrait");
    t->item(RADIO, 204, y + 23, 64, 10, rad2, C_BUTTON, u"L&andscape");
    y += 42;
    if (page) {
        t->item(GROUPBOX, 8, y, 264, 46, 0xFFFF, C_BUTTON, metric ? u"Margins (millimetres)" : u"Margins (inches)");
        t->item(0, 16, y + 14, 30, 8, 0xFFFF, C_STATIC, u"&Left:"); t->item(EDIT | TAB | GROUP, 50, y + 12, 40, 12, edt4, C_EDIT, u"");
        t->item(0, 140, y + 14, 30, 8, 0xFFFF, C_STATIC, u"&Right:"); t->item(EDIT | TAB, 174, y + 12, 40, 12, edt6, C_EDIT, u"");
        t->item(0, 16, y + 30, 30, 8, 0xFFFF, C_STATIC, u"&Top:"); t->item(EDIT | TAB, 50, y + 28, 40, 12, edt5, C_EDIT, u"");
        t->item(0, 140, y + 30, 30, 8, 0xFFFF, C_STATIC, u"&Bottom:"); t->item(EDIT | TAB, 174, y + 28, 40, 12, edt7, C_EDIT, u"");
        y += 52;
    }
    t->item(DEFPUSH | TAB | GROUP, 164, y + 4, 50, 14, IDOK_, C_BUTTON, u"OK");
    t->item(TAB, 222, y + 4, 50, 14, IDCANCEL_, C_BUTTON, u"Cancel");
    return t;
}

/* ================================================================== PrintDlg */

BOOL finish_print_dlg(PRINTDLG_ *pd, bool wide, DWORD f, bool had_devmode, bool used_hook, choice &c)
{
    if (used_hook && had_devmode && pd->hDevMode) {
        /* Preserve caller/hook-modified DEVMODE fields (e.g. dmDuplex) while writing back dialog edits in place. */
        void *m = glock(pd->hDevMode);
        size_t msz = gsize(pd->hDevMode);
        if (m) {
            if (wide) {
                auto *dm = (tt_devmodew *)m;
                if (f & PD_PRINTSETUP) {
                    if (msz >= offsetof(tt_devmodew, dmPaperSize) + sizeof(short)) {
                        dm->dmFields = (dm->dmFields & ~(DWORD)(0x4 | 0x8)) | (c.dm.dmFields & (0x1 | 0x2 | 0x10000));
                        dm->dmOrientation = c.dm.dmOrientation;
                        dm->dmPaperSize = c.dm.dmPaperSize;
                    }
                    if (msz >= offsetof(tt_devmodew, dmFormName) + sizeof(dm->dmFormName))
                        memcpy(dm->dmFormName, c.dm.dmFormName, sizeof(dm->dmFormName));
                } else if (msz >= offsetof(tt_devmodew, dmCollate) + sizeof(short)) {
                    dm->dmCopies = c.dm.dmCopies;
                    dm->dmCollate = c.dm.dmCollate;
                }
            } else {
                auto *dm = (tt_devmodea *)m;
                if (f & PD_PRINTSETUP) {
                    if (msz >= offsetof(tt_devmodea, dmPaperSize) + sizeof(short)) {
                        dm->dmFields = (dm->dmFields & ~(DWORD)(0x4 | 0x8)) | (c.dm.dmFields & (0x1 | 0x2 | 0x10000));
                        dm->dmOrientation = c.dm.dmOrientation;
                        dm->dmPaperSize = c.dm.dmPaperSize;
                    }
                    if (msz >= offsetof(tt_devmodea, dmFormName) + sizeof(dm->dmFormName)) {
                        tt_devmodea a;
                        tt_devmode_w_to_a(&c.dm, &a);
                        memcpy(dm->dmFormName, a.dmFormName, sizeof(dm->dmFormName));
                    }
                } else if (msz >= offsetof(tt_devmodea, dmCollate) + sizeof(short)) {
                    dm->dmCopies = c.dm.dmCopies;
                    dm->dmCollate = c.dm.dmCollate;
                }
            }
            gunlock(pd->hDevMode);
        }
        HANDLE dummy_dm = nullptr;
        if (!choice_to_handles(c, &dummy_dm, &pd->hDevNames)) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE); return FALSE; }
        gfree(dummy_dm);
        choice_from_handles(&c, pd->hDevMode, pd->hDevNames, wide);
    } else if (!choice_to_handles(c, &pd->hDevMode, &pd->hDevNames)) {
        tt_comdlg_set_error(CDERR_MEMALLOCFAILURE); return FALSE;
    }
    if (f & (PD_RETURNDC | PD_RETURNIC)) {
        pd->hDC = choice_dc(c, !(f & PD_RETURNDC));
        if (!pd->hDC) { tt_comdlg_set_error(PDERR_CREATEICFAILURE); return FALSE; }
    }
    return TRUE;
}

BOOL print_dlg(PRINTDLG_ *pd, bool wide)
{
    tt_comdlg_set_error(0);
    if (!pd || !tt_mem_readable(pd, sizeof(DWORD))) { tt_comdlg_set_error(CDERR_INITIALIZATION); return FALSE; }
    if (pd->lStructSize != sizeof(PRINTDLG_)) { tt_comdlg_set_error(CDERR_STRUCTSIZE); return FALSE; }
    if (!tt_mem_writable(pd, sizeof(PRINTDLG_))) { tt_comdlg_set_error(CDERR_INITIALIZATION); return FALSE; }
    DWORD f = pd->Flags;
    if ((f & PD_ENABLEPRINTHOOK && !pd->lpfnPrintHook) || (f & PD_ENABLESETUPHOOK && !pd->lpfnSetupHook)) { tt_comdlg_set_error(CDERR_NOHOOK); return FALSE; }
    if (f & PD_RETURNDEFAULT) {
        if (pd->hDevMode || pd->hDevNames) { tt_comdlg_set_error(PDERR_RETDEFFAILURE); return FALSE; }
        choice c;
        if (!choice_from_handles(&c, nullptr, nullptr, wide)) { tt_comdlg_set_error(PDERR_PRINTERNOTFOUND); return FALSE; }
        if (!choice_to_handles(c, &pd->hDevMode, &pd->hDevNames)) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE); return FALSE; }
        if (f & (PD_RETURNDC | PD_RETURNIC)) {
            pd->hDC = choice_dc(c, !(f & PD_RETURNDC));
            if (!pd->hDC) { tt_comdlg_set_error(PDERR_CREATEICFAILURE); return FALSE; }
        }
        return TRUE;
    }
    HANDLE unlock_tmpl = nullptr;
    const void *custom_tmpl = nullptr;
    if (f & PD_PRINTSETUP) {
        custom_tmpl = load_custom_template(pd->hInstance, pd->lpSetupTemplateName, pd->hSetupTemplate,
                                           (f & PD_ENABLESETUPTEMPLATE) != 0, (f & PD_ENABLESETUPTEMPLATEHANDLE) != 0, wide, &unlock_tmpl);
    } else {
        custom_tmpl = load_custom_template(pd->hInstance, pd->lpPrintTemplateName, pd->hPrintTemplate,
                                           (f & PD_ENABLEPRINTTEMPLATE) != 0, (f & PD_ENABLEPRINTTEMPLATEHANDLE) != 0, wide, &unlock_tmpl);
    }
    tt::UnwindUndo tmpl_undo(unlock_tmpl, [](void *p) { if (p) gunlock((HANDLE)p); });
    GlbUnlock tmpl_guard{ unlock_tmpl, &tmpl_undo };
    bool had_devmode = pd->hDevMode != nullptr;
    bool used_hook = false;
    if (f & PD_PRINTSETUP) {
        setup_state *s = new (std::nothrow) setup_state();
        if (!s) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE); return FALSE; }
        tt::UnwindUndo s_undo(s, ctl_drop_user<setup_state>);
        UserPin<setup_state> own{ s, &s_undo };
        if (!choice_from_handles(&s->c, pd->hDevMode, pd->hDevNames, wide)) { tt_comdlg_set_error(PDERR_PRINTERNOTFOUND); return FALSE; }
        if (f & PD_ENABLESETUPHOOK) { s->hook = (comdlg_hook_t)pd->lpfnSetupHook; s->hook_lparam = pd; used_hook = true; }
        INT_PTR r = custom_tmpl ? run_dialog_raw(pd->hwndOwner, custom_tmpl, setup_proc, s, wide)
                                : run_dialog_owned(pd->hwndOwner, setup_template(false, true), setup_proc, s, wide);
        if (r != IDOK_) return FALSE;
        if (!tt_mem_writable(pd, sizeof(PRINTDLG_))) { tt_comdlg_set_error(CDERR_INITIALIZATION); return FALSE; }
        return finish_print_dlg(pd, wide, f, had_devmode, used_hook, s->c);
    }
    print_state *s = new (std::nothrow) print_state();
    if (!s) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE); return FALSE; }
    tt::UnwindUndo s_undo(s, ctl_drop_user<print_state>);
    UserPin<print_state> own{ s, &s_undo };
    if (!choice_from_handles(&s->c, pd->hDevMode, pd->hDevNames, wide)) { tt_comdlg_set_error(PDERR_PRINTERNOTFOUND); return FALSE; }
    s->flags = f;
    s->min_page = pd->nMinPage; s->max_page = pd->nMaxPage < pd->nMinPage ? pd->nMinPage : pd->nMaxPage;
    s->from = pd->nFromPage; s->to = pd->nToPage;
    s->copies = pd->hDevMode && s->c.dm.dmCopies > 0 ? s->c.dm.dmCopies : pd->nCopies ? pd->nCopies : 1;
    s->collate = (f & PD_COLLATE) || (pd->hDevMode && (f & PD_USEDEVMODECOPIESANDCOLLATE) && s->c.dm.dmCollate == 1);
    if (f & PD_ENABLEPRINTHOOK) { s->hook = (comdlg_hook_t)pd->lpfnPrintHook; s->hook_lparam = pd; used_hook = true; }
    INT_PTR r = custom_tmpl ? run_dialog_raw(pd->hwndOwner, custom_tmpl, print_proc, s, wide)
                            : run_dialog_owned(pd->hwndOwner, print_template(false), print_proc, s, wide);
    if (r != IDOK_) return FALSE;   /* cancelled: CommDlgExtendedError 0 */
    if (!tt_mem_writable(pd, sizeof(PRINTDLG_))) { tt_comdlg_set_error(CDERR_INITIALIZATION); return FALSE; }
    pd->Flags = s->flags;
    pd->nFromPage = s->from; pd->nToPage = s->to;
    if (f & PD_USEDEVMODECOPIESANDCOLLATE) { s->c.dm.dmCopies = (short)s->copies; s->c.dm.dmCollate = s->collate ? 1 : 0; pd->nCopies = 1; }
    else { s->c.dm.dmCopies = 1; pd->nCopies = (WORD)s->copies; if (s->collate) pd->Flags |= PD_COLLATE; }
    return finish_print_dlg(pd, wide, f, had_devmode, used_hook, s->c);
}

/* ================================================================== PrintDlgEx */

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
HRESULT print_dlg_ex(PRINTDLGEX_ *pd, bool wide)
{
    tt_comdlg_set_error(0);
    /* Win11 26100: NULL faults reading lStructSize; a wrong size is E_INVALIDARG with CDERR_STRUCTSIZE */
    if (!pd) { ULONG_PTR info[2] = { 0, 0 }; tt_RaiseException(0xC0000005u, 0, 2, info); return E_INVALIDARG_; }
    DWORD sz = 0;
    if (!tt_peek_copy(&sz, pd, sizeof(DWORD))) return E_INVALIDARG_;
    if (sz != sizeof(PRINTDLGEX_)) { tt_comdlg_set_error(CDERR_STRUCTSIZE); return E_INVALIDARG_; }
    if (!tt_mem_writable(pd, sizeof(PRINTDLGEX_))) return E_INVALIDARG_;
    PRINTDLGEX_ snap{};
    if (!tt_peek_copy(&snap, pd, sizeof(snap))) return E_INVALIDARG_;
    DWORD f = snap.Flags;
    UI("user32", IsWindow, BOOL (WINAPI *)(HWND));
    UI("user32", GetDesktopWindow, HWND (WINAPI *)(void));
    UI("gdi32", DeleteDC, BOOL (WINAPI *)(HDC));
    auto owner_valid = [&](HWND h) { return IsWindow_(h) || (GetDesktopWindow_ && h == GetDesktopWindow_()); };
    if (f & PD_RETURNDEFAULT) {
        if (snap.hDevMode || snap.hDevNames) { tt_comdlg_set_error(PDERR_RETDEFFAILURE); return E_INVALIDARG_; }
        if (!snap.hwndOwner || !owner_valid(snap.hwndOwner)) return E_HANDLE_;
        choice c;
        if (!choice_from_handles(&c, nullptr, nullptr, wide)) return E_INVALIDARG_;
        HANDLE new_dm = nullptr, new_dn = nullptr;
        if (!choice_to_handles(c, &new_dm, &new_dn)) return E_OUTOFMEMORY_;
        HDC new_dc = (f & (PD_RETURNDC | PD_RETURNIC)) ? choice_dc(c, !(f & PD_RETURNDC)) : nullptr;
        PRINTDLGEX_ out = snap;
        out.hDevMode = new_dm;
        out.hDevNames = new_dn;
        if (f & (PD_RETURNDC | PD_RETURNIC)) out.hDC = new_dc;
        if (!tt_mem_writable(pd, sizeof(out)) || !tt_probe_poke_copy(pd, &out, sizeof(out))) {
            if (new_dc && DeleteDC_) DeleteDC_(new_dc);
            gfree(new_dm); gfree(new_dn);
            return E_INVALIDARG_;
        }
        return S_OK;
    }
    if (!snap.hwndOwner || !owner_valid(snap.hwndOwner)) return E_HANDLE_;
    if (snap.nStartPage != 0xFFFFFFFFu /* START_PAGE_GENERAL */ && snap.nStartPage >= snap.nPropertyPages) return E_INVALIDARG_;
    DWORD n_ranges = snap.nPageRanges;
    DWORD max_ranges = snap.nMaxPageRanges;
    PRINTPAGERANGE_ *ranges_ptr = snap.lpPageRanges;
    if (!(f & PD_NOPAGENUMS)) {
        if (n_ranges > max_ranges || !max_ranges || !ranges_ptr)
            return E_INVALIDARG_;
        if (n_ranges && !tt_probe_read_array(ranges_ptr, n_ranges, sizeof(PRINTPAGERANGE_)))
            return E_INVALIDARG_;
    }
    tt::CallRefs cb_refs;
    void *cb_iface = nullptr;
    if (snap.lpCallback && tt_probe_com_slots(snap.lpCallback, { 0 }, true)) {
        typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
        qi_t qi_fn = nullptr;
        if (peek_com_slot(snap.lpCallback, 0, &qi_fn)) {
            GUID iid_cb = { 0x5852A2C3, 0x6530, 0x11D1, { 0xB6,0xA3,0x00,0x00,0xF8,0x75,0x7B,0xF9 } };
            __asm__ volatile("" : "+m"(iid_cb));
            HRESULT qhr = E_NOINTERFACE;
            { tt::AppCall app; qhr = qi_fn(snap.lpCallback, &iid_cb, &cb_iface); }
            if (qhr == S_OK && cb_iface) {
                cb_refs.hold(cb_iface, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            } else {
                cb_iface = nullptr;
            }
        }
    }
    HANDLE unlock_tmpl = nullptr;
    const void *custom_tmpl = load_custom_template(snap.hInstance, snap.lpPrintTemplateName, (HANDLE)snap.hInstance,
                                                   (f & PD_ENABLEPRINTTEMPLATE) != 0,
                                                   (f & PD_ENABLEPRINTTEMPLATEHANDLE) != 0, wide, &unlock_tmpl);
    tt::UnwindUndo tmpl_undo(unlock_tmpl, [](void *p) { if (p) gunlock((HANDLE)p); });
    GlbUnlock tmpl_guard{ unlock_tmpl, &tmpl_undo };
    print_state *s = new (std::nothrow) print_state();
    if (!s) return E_OUTOFMEMORY_;
    tt::UnwindUndo s_undo(s, ctl_drop_user<print_state>);
    UserPin<print_state> own{ s, &s_undo };
    if (!choice_from_handles(&s->c, snap.hDevMode, snap.hDevNames, wide)) return E_INVALIDARG_;
    s->flags = f; s->ex = true; s->callback = cb_iface; s->hook_lparam = pd;
    s->min_page = snap.nMinPage; s->max_page = snap.nMaxPage < snap.nMinPage ? snap.nMinPage : snap.nMaxPage;
    s->max_ranges = max_ranges;
    if (!(f & PD_NOPAGENUMS) && n_ranges) {
        size_t rbytes = 0;
        if (!tt::checked_mul((size_t)n_ranges, sizeof(PRINTPAGERANGE_), &rbytes) || !tt::try_alloc_probe(rbytes))
            return E_OUTOFMEMORY_;
        s->ranges.resize(n_ranges);
        if (!tt_peek_copy(s->ranges.data(), ranges_ptr, rbytes))
            return E_INVALIDARG_;
    }
    s->copies = snap.hDevMode && s->c.dm.dmCopies > 0 ? s->c.dm.dmCopies : snap.nCopies ? snap.nCopies : 1;
    s->collate = (f & PD_COLLATE) || (snap.hDevMode && (f & PD_USEDEVMODECOPIESANDCOLLATE) && s->c.dm.dmCollate == 1);
    INT_PTR r = custom_tmpl ? run_dialog_raw(snap.hwndOwner, custom_tmpl, print_proc, s, wide)
                            : run_dialog_owned(snap.hwndOwner, print_template(true), print_proc, s, wide);
    s->callback = nullptr;
    if (!tt_mem_writable(pd, sizeof(PRINTDLGEX_))) return E_INVALIDARG_;
    if (r != IDOK_) {
        DWORD act = 0 /* PD_RESULT_CANCEL */;
        return tt_probe_poke_copy(&pd->dwResultAction, &act, sizeof(act)) ? S_OK : E_INVALIDARG_;
    }
    PRINTDLGEX_ cur{};
    if (!tt_peek_copy(&cur, pd, sizeof(cur))) return E_INVALIDARG_;
    DWORD new_flags = s->flags;
    DWORD new_copies;
    if (f & PD_USEDEVMODECOPIESANDCOLLATE) {
        s->c.dm.dmCopies = (short)s->copies;
        s->c.dm.dmCollate = s->collate ? 1 : 0;
        new_copies = 1;
    } else {
        s->c.dm.dmCopies = 1;
        new_copies = (DWORD)s->copies;
        if (s->collate) new_flags |= PD_COLLATE;
    }
    HANDLE new_dm = nullptr, new_dn = nullptr;
    if (!choice_to_handles(s->c, &new_dm, &new_dn)) return E_OUTOFMEMORY_;
    HANDLE old_dm = cur.hDevMode, old_dn = cur.hDevNames;
    cur.Flags = new_flags;
    if ((s->flags & PD_PAGENUMS) && !(f & PD_NOPAGENUMS) && cur.lpPageRanges) {
        size_t wr_bytes = 0;
        if (tt::checked_mul(s->ranges.size(), sizeof(PRINTPAGERANGE_), &wr_bytes) &&
            (!wr_bytes || (tt_mem_writable(cur.lpPageRanges, wr_bytes) && tt_probe_poke_copy(cur.lpPageRanges, s->ranges.data(), wr_bytes)))) {
            cur.nPageRanges = (DWORD)s->ranges.size();
        }
    }
    cur.nCopies = new_copies;
    cur.hDevMode = new_dm;
    cur.hDevNames = new_dn;
    HDC new_dc = (f & (PD_RETURNDC | PD_RETURNIC)) ? choice_dc(s->c, !(f & PD_RETURNDC)) : nullptr;
    if (f & (PD_RETURNDC | PD_RETURNIC)) cur.hDC = new_dc;
    cur.dwResultAction = 1 /* PD_RESULT_PRINT */;
    if (!tt_mem_writable(pd, sizeof(cur)) || !tt_probe_poke_copy(pd, &cur, sizeof(cur))) {
        if (new_dc && DeleteDC_) DeleteDC_(new_dc);
        gfree(new_dm); gfree(new_dn);
        return E_INVALIDARG_;
    }
    if (old_dm && old_dm != new_dm) gfree(old_dm);
    if (old_dn && old_dn != new_dn) gfree(old_dn);
    return S_OK;
}

/* ================================================================== PageSetupDlg */

bool locale_metric()
{
    UI("kernel32", GetLocaleInfoW, int (WINAPI *)(DWORD, DWORD, WCHAR *, int));
    WCHAR b[4] = {};
    return !(GetLocaleInfoW_ && GetLocaleInfoW_(0x400, 0xD /* LOCALE_IMEASURE */, b, 4) > 0 && b[0] == '1');
}
/* the oriented sheet in the dialog's units */
POINT paper_size(const tt_devmodew &dm, bool metric)
{
    int w, h;
    if (dm.dmPaperSize == 256 && dm.dmPaperWidth > 0 && dm.dmPaperLength > 0) { w = dm.dmPaperWidth * 100; h = dm.dmPaperLength * 100; }
    else { const tt_form *f = tt_form_by_id(dm.dmPaperSize); if (!f) f = tt_form_by_id(9); w = f->w; h = f->h; }
    if (dm.dmOrientation == 2) { int t = w; w = h; h = t; }
    if (metric) return { (w + 5) / 10, (h + 5) / 10 };                       /* 1/100 mm */
    return { (LONG)((w * 10LL + 127) / 254), (LONG)((h * 10LL + 127) / 254) };   /* 1/1000 in */
}
BOOL page_setup_dlg(PAGESETUPDLG_ *ps, bool wide)
{
    tt_comdlg_set_error(0);
    if (!ps || !tt_mem_readable(ps, sizeof(DWORD))) { tt_comdlg_set_error(CDERR_INITIALIZATION); return FALSE; }
    if (ps->lStructSize != sizeof(PAGESETUPDLG_)) { tt_comdlg_set_error(CDERR_STRUCTSIZE); return FALSE; }
    if (!tt_mem_writable(ps, sizeof(PAGESETUPDLG_))) { tt_comdlg_set_error(CDERR_INITIALIZATION); return FALSE; }
    DWORD f = ps->Flags;
    if ((f & PSD_ENABLEPAGESETUPHOOK && !ps->lpfnPageSetupHook) || (f & PSD_ENABLEPAGEPAINTHOOK && !ps->lpfnPagePaintHook)) { tt_comdlg_set_error(CDERR_NOHOOK); return FALSE; }
    if ((f & PSD_INHUNDREDTHSOFMILLIMETERS) && (f & PSD_INTHOUSANDTHSOFINCHES)) { tt_comdlg_set_error(PDERR_INITFAILURE); return FALSE; }
    bool metric = f & PSD_INHUNDREDTHSOFMILLIMETERS ? true : f & PSD_INTHOUSANDTHSOFINCHES ? false : locale_metric();
    if (!(f & (PSD_INHUNDREDTHSOFMILLIMETERS | PSD_INTHOUSANDTHSOFINCHES))) ps->Flags |= metric ? PSD_INHUNDREDTHSOFMILLIMETERS : PSD_INTHOUSANDTHSOFINCHES;
    LONG def = metric ? 2500 : 1000;   /* 25 mm / 1 inch */
    RECT margin = f & PSD_MARGINS ? ps->rtMargin : RECT { def, def, def, def };
    if (f & PSD_RETURNDEFAULT) {
        if (ps->hDevMode || ps->hDevNames) { tt_comdlg_set_error(PDERR_RETDEFFAILURE); return FALSE; }
        choice c;
        if (!choice_from_handles(&c, nullptr, nullptr, wide)) { tt_comdlg_set_error(PDERR_PRINTERNOTFOUND); return FALSE; }
        if (!choice_to_handles(c, &ps->hDevMode, &ps->hDevNames)) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE); return FALSE; }
        ps->ptPaperSize = paper_size(c.dm, metric);
        ps->rtMinMargin = {};   /* the printers print the whole sheet */
        if (!(f & PSD_MARGINS)) ps->rtMargin = margin;
        return TRUE;
    }
    HANDLE unlock_tmpl = nullptr;
    const void *custom_tmpl = load_custom_template(ps->hInstance, ps->lpPageSetupTemplateName, ps->hPageSetupTemplate,
                                                   (f & PSD_ENABLEPAGESETUPTEMPLATE) != 0,
                                                   (f & PSD_ENABLEPAGESETUPTEMPLATEHANDLE) != 0, wide, &unlock_tmpl);
    tt::UnwindUndo tmpl_undo(unlock_tmpl, [](void *p) { if (p) gunlock((HANDLE)p); });
    GlbUnlock tmpl_guard{ unlock_tmpl, &tmpl_undo };
    setup_state *s = new (std::nothrow) setup_state();
    if (!s) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE); return FALSE; }
    tt::UnwindUndo s_undo(s, ctl_drop_user<setup_state>);
    UserPin<setup_state> own{ s, &s_undo };
    if (!choice_from_handles(&s->c, ps->hDevMode, ps->hDevNames, wide)) { tt_comdlg_set_error(PDERR_PRINTERNOTFOUND); return FALSE; }
    s->page = true; s->metric = metric; s->flags = f; s->margin = margin;
    s->hook_lparam = ps;
    if (f & PSD_ENABLEPAGESETUPHOOK) s->hook = (comdlg_hook_t)ps->lpfnPageSetupHook;
    if (f & PSD_ENABLEPAGEPAINTHOOK) s->paint_hook = (comdlg_hook_t)ps->lpfnPagePaintHook;
    INT_PTR dr = custom_tmpl ? run_dialog_raw(ps->hwndOwner, custom_tmpl, setup_proc, s, wide)
                             : run_dialog_owned(ps->hwndOwner, setup_template(true, metric), setup_proc, s, wide);
    if (dr != IDOK_) return FALSE;
    if (!tt_mem_writable(ps, sizeof(PAGESETUPDLG_))) { tt_comdlg_set_error(CDERR_INITIALIZATION); return FALSE; }
    if (!choice_to_handles(s->c, &ps->hDevMode, &ps->hDevNames)) { tt_comdlg_set_error(CDERR_MEMALLOCFAILURE); return FALSE; }
    ps->ptPaperSize = paper_size(s->c.dm, metric);
    ps->rtMinMargin = {};
    ps->rtMargin = s->margin;
    return TRUE;
}

}   /* namespace */

static WINAPI BOOL tt_PrintDlgW(void *pd) { return print_dlg((PRINTDLG_ *)pd, true); }
static WINAPI BOOL tt_PrintDlgA(void *pd) { return print_dlg((PRINTDLG_ *)pd, false); }
static WINAPI HRESULT tt_PrintDlgExW(void *pd) { return print_dlg_ex((PRINTDLGEX_ *)pd, true); }
static WINAPI HRESULT tt_PrintDlgExA(void *pd) { return print_dlg_ex((PRINTDLGEX_ *)pd, false); }
static WINAPI BOOL tt_PageSetupDlgW(void *ps) { return page_setup_dlg((PAGESETUPDLG_ *)ps, true); }
static WINAPI BOOL tt_PageSetupDlgA(void *ps) { return page_setup_dlg((PAGESETUPDLG_ *)ps, false); }

TT_EXPORTS("comdlg32", comdlg32_print,
    TT_X(PrintDlgW), TT_X(PrintDlgA), TT_X(PrintDlgExW), TT_X(PrintDlgExA), TT_X(PageSetupDlgW), TT_X(PageSetupDlgA))
