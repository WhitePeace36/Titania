/*
 * RichEdit: riched20.dll (RichEdit20A/W), msftedit.dll (RICHEDIT50W) and riched32.dll (RichEdit,
 * the 1.0 class, served by the same control). Loading one of the DLLs registers its classes.
 *
 *  - Document: UTF-16 text with a character format per character and a paragraph format per
 *    paragraph (src/richedit.h); paragraphs end with '\r', the last one with an implicit mark that
 *    a selection may include (cp = length + 1).
 *  - Text in: WM_SETTEXT, EM_SETTEXTEX (ST_SELECTION, ST_KEEPUNDO, code pages, RTF strings),
 *    EM_REPLACESEL, EM_STREAMIN (SF_TEXT, SF_UNICODE, SF_USECODEPAGE, SF_RTF, SFF_SELECTION).
 *    "\r\n" and "\n" become '\r', "\r\r\n" a space; single-line controls keep the first line.
 *  - Text out: WM_GETTEXT(LENGTH) (with "\r\n"), EM_GETTEXTEX, EM_GETTEXTLENGTHEX, EM_GETTEXTRANGE,
 *    EM_GETSELTEXT, EM_GETLINE, EM_STREAMOUT (text and RTF, src/richedit_rtf.cpp).
 *  - Formats: EM_SET/GETCHARFORMAT (CHARFORMAT and CHARFORMAT2, A and W; SCF_DEFAULT, SCF_SELECTION,
 *    SCF_WORD, SCF_ALL), EM_SET/GETPARAFORMAT (PARAFORMAT and PARAFORMAT2), WM_SETFONT,
 *    EM_SETBKGNDCOLOR, EM_SETZOOM/EM_GETZOOM, EM_SETFONTSIZE.
 *  - Layout and painting: word wrap at the format rectangle (or none: WS_HSCROLL, ES_AUTOHSCROLL
 *    without a target device, EM_SETTARGETDEVICE(0, 1)), fonts per character format, alignment
 *    (justify included), indents, tabs, space before/after, line spacing rules, bullets and
 *    numbering, links in the hot-track colour, the selection and the caret. Read-only controls
 *    keep their window colour; disabled ones are grey.
 *  - Scrolling: pixel-precise, WS_VSCROLL/WS_HSCROLL bars that appear when needed
 *    (ES_DISABLENOSCROLL keeps them), EM_SCROLL, EM_LINESCROLL, EM_SCROLLCARET,
 *    EM_GET/SETSCROLLPOS, EM_GETFIRSTVISIBLELINE, the mouse wheel.
 *  - Lines: EM_GETLINECOUNT, EM_LINEINDEX, EM_LINELENGTH, EM_(EX)LINEFROMCHAR, EM_POSFROMCHAR (2.0
 *    and 1.0 conventions), EM_CHARFROMPOS, EM_GETRECT/EM_SETRECT(NP), EM_SETMARGINS.
 *  - Editing: keyboard (arrows, words, Home/End, PgUp/PgDn, Shift selection, Backspace/Delete,
 *    Enter, Shift+Enter for a soft break, Tab, Ctrl+A/C/X/V/Z/Y), mouse selection (drag,
 *    double-click words, Shift+click), clipboard (text and RTF), multi-level undo/redo with typing
 *    grouped, text limits, read-only.
 *  - Notifications: EN_CHANGE/EN_UPDATE, EN_SELCHANGE, EN_LINK (links set with CFE_LINK, RTF
 *    HYPERLINK fields and EM_AUTOURLDETECT), EN_MSGFILTER, EN_REQUESTRESIZE, EN_SETFOCUS/KILLFOCUS,
 *    EN_MAXTEXT, EN_VSCROLL/EN_HSCROLL; EM_SETEVENTMASK.
 * Not here yet: OLE objects and IRichEditOle, windowless ITextServices (CreateTextServices fails
 * with E_NOTIMPL), printing (EM_FORMATRANGE), tables beyond tab-separated rows, IME composition
 * display.
 */
#include "ui.h"
#include "util/unwind_undo.h"
#include "util/com_box.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "nls.h"
#include "com.h"
#include "richedit.h"
#include "controls_ref.h"
#include "util/ascii.h"
#include "util/call_refs.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/com_slots.h"
#include "util/k32_alloc.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/oleaut_decl.h"
#include "util/file_save.h"
#include <algorithm>
#include <cmath>
#include <deque>
#include <memory>
#include <new>
#include <unordered_map>
#include <unordered_set>
#include <wctype.h>

using namespace tt_ui;
using namespace tt_re;

extern uint32_t tt_richedit_dirty_scroll_count;
namespace tt_user32 { bool runtime_takes_unicode(const tt_window *w, const void *p, bool unicode, UINT m); }

namespace {

template <typename T> static inline bool re_peek(const T *src, T *dst)
{
    return src && tt_mem_readable(src, sizeof(T)) && tt_probe_peek_copy(dst, src, sizeof(T));
}
template <typename T> static inline bool re_poke(T *dst, const T &val)
{
    return dst && tt_mem_writable(dst, sizeof(T)) && tt_probe_poke_copy(dst, &val, sizeof(T));
}
static inline bool re_peek_u16_s(const WCHAR *p, size_t wlen, std::u16string &out, bool *oom = nullptr)
{
    if (oom) *oom = false;
    out.clear();
    if (!wlen) return true;
    if (!tt::try_str_reset_resize(out, wlen)) { if (oom) *oom = true; return false; }
    if (!tt_probe_peek_copy(out.data(), p, wlen * sizeof(char16_t))) { out.clear(); return false; }
    return true;
}

enum : UINT {
    WM_USER_ = 0x400,
    EM_GETSEL_ = 0xB0, EM_SETSEL_ = 0xB1, EM_GETRECT_ = 0xB2, EM_SETRECT_ = 0xB3, EM_SETRECTNP_ = 0xB4, EM_SCROLL_ = 0xB5, EM_LINESCROLL_ = 0xB6,
    EM_SCROLLCARET_ = 0xB7, EM_GETMODIFY_ = 0xB8, EM_SETMODIFY_ = 0xB9, EM_GETLINECOUNT_ = 0xBA, EM_LINEINDEX_ = 0xBB, EM_GETTHUMB_ = 0xBE,
    EM_LINELENGTH_ = 0xC1, EM_REPLACESEL_ = 0xC2, EM_GETLINE_ = 0xC4, EM_LIMITTEXT_ = 0xC5, EM_CANUNDO_ = 0xC6, EM_UNDO_ = 0xC7, EM_FMTLINES_ = 0xC8,
    EM_LINEFROMCHAR_ = 0xC9, EM_SETTABSTOPS_ = 0xCB, EM_SETPASSWORDCHAR_ = 0xCC, EM_EMPTYUNDOBUFFER_ = 0xCD, EM_GETFIRSTVISIBLELINE_ = 0xCE,
    EM_SETREADONLY_ = 0xCF, EM_SETWORDBREAKPROC_ = 0xD0, EM_GETWORDBREAKPROC_ = 0xD1, EM_GETPASSWORDCHAR_ = 0xD2, EM_SETMARGINS_ = 0xD3,
    EM_GETMARGINS_ = 0xD4, EM_GETLIMITTEXT_ = 0xD5, EM_POSFROMCHAR_ = 0xD6, EM_CHARFROMPOS_ = 0xD7,
    EM_CANPASTE_ = WM_USER_ + 50, EM_DISPLAYBAND_ = WM_USER_ + 51, EM_EXGETSEL_ = WM_USER_ + 52, EM_EXLIMITTEXT_ = WM_USER_ + 53,
    EM_EXLINEFROMCHAR_ = WM_USER_ + 54, EM_EXSETSEL_ = WM_USER_ + 55, EM_FINDTEXT_ = WM_USER_ + 56, EM_FORMATRANGE_ = WM_USER_ + 57,
    EM_GETCHARFORMAT_ = WM_USER_ + 58, EM_GETEVENTMASK_ = WM_USER_ + 59, EM_GETOLEINTERFACE_ = WM_USER_ + 60, EM_GETPARAFORMAT_ = WM_USER_ + 61,
    EM_GETSELTEXT_ = WM_USER_ + 62, EM_HIDESELECTION_ = WM_USER_ + 63, EM_PASTESPECIAL_ = WM_USER_ + 64, EM_REQUESTRESIZE_ = WM_USER_ + 65,
    EM_SELECTIONTYPE_ = WM_USER_ + 66, EM_SETBKGNDCOLOR_ = WM_USER_ + 67, EM_SETCHARFORMAT_ = WM_USER_ + 68, EM_SETEVENTMASK_ = WM_USER_ + 69,
    EM_SETOLECALLBACK_ = WM_USER_ + 70, EM_SETPARAFORMAT_ = WM_USER_ + 71, EM_SETTARGETDEVICE_ = WM_USER_ + 72, EM_STREAMIN_ = WM_USER_ + 73,
    EM_STREAMOUT_ = WM_USER_ + 74, EM_GETTEXTRANGE_ = WM_USER_ + 75, EM_FINDWORDBREAK_ = WM_USER_ + 76, EM_SETOPTIONS_ = WM_USER_ + 77,
    EM_GETOPTIONS_ = WM_USER_ + 78, EM_FINDTEXTEX_ = WM_USER_ + 79, EM_GETWORDBREAKPROCEX_ = WM_USER_ + 80, EM_SETWORDBREAKPROCEX_ = WM_USER_ + 81,
    EM_SETUNDOLIMIT_ = WM_USER_ + 82, EM_REDO_ = WM_USER_ + 84, EM_CANREDO_ = WM_USER_ + 85, EM_GETUNDONAME_ = WM_USER_ + 86,
    EM_GETREDONAME_ = WM_USER_ + 87, EM_STOPGROUPTYPING_ = WM_USER_ + 88, EM_SETTEXTMODE_ = WM_USER_ + 89, EM_GETTEXTMODE_ = WM_USER_ + 90,
    EM_AUTOURLDETECT_ = WM_USER_ + 91, EM_GETAUTOURLDETECT_ = WM_USER_ + 92, EM_SETPALETTE_ = WM_USER_ + 93, EM_GETTEXTEX_ = WM_USER_ + 94,
    EM_GETTEXTLENGTHEX_ = WM_USER_ + 95, EM_SHOWSCROLLBAR_ = WM_USER_ + 96, EM_SETTEXTEX_ = WM_USER_ + 97, EM_SETPUNCTUATION_ = WM_USER_ + 100,
    EM_GETPUNCTUATION_ = WM_USER_ + 101, EM_SETWORDWRAPMODE_ = WM_USER_ + 102, EM_GETWORDWRAPMODE_ = WM_USER_ + 103,
    EM_SETLANGOPTIONS_ = WM_USER_ + 120, EM_GETLANGOPTIONS_ = WM_USER_ + 121, EM_GETIMECOMPMODE_ = WM_USER_ + 122,
    EM_FINDTEXTW_ = WM_USER_ + 123, EM_FINDTEXTEXW_ = WM_USER_ + 124, EM_SETBIDIOPTIONS_ = WM_USER_ + 200, EM_GETBIDIOPTIONS_ = WM_USER_ + 201,
    EM_SETTYPOGRAPHYOPTIONS_ = WM_USER_ + 202, EM_GETTYPOGRAPHYOPTIONS_ = WM_USER_ + 203, EM_SETEDITSTYLE_ = WM_USER_ + 204,
    EM_GETEDITSTYLE_ = WM_USER_ + 205, EM_GETSCROLLPOS_ = WM_USER_ + 221, EM_SETSCROLLPOS_ = WM_USER_ + 222, EM_SETFONTSIZE_ = WM_USER_ + 223,
    EM_GETZOOM_ = WM_USER_ + 224, EM_SETZOOM_ = WM_USER_ + 225,
};
enum : DWORD {
    ENM_CHANGE = 0x1, ENM_UPDATE = 0x2, ENM_SCROLL = 0x4, ENM_KEYEVENTS = 0x10000, ENM_MOUSEEVENTS = 0x20000, ENM_REQUESTRESIZE = 0x40000,
    ENM_SELCHANGE = 0x80000, ENM_LINK = 0x04000000,
};
enum : UINT {
    EN_SETFOCUS = 0x100, EN_KILLFOCUS = 0x200, EN_CHANGE = 0x300, EN_UPDATE = 0x400, EN_MAXTEXT = 0x501, EN_HSCROLL = 0x601, EN_VSCROLL = 0x602,
    EN_MSGFILTER = 0x700, EN_REQUESTRESIZE = 0x701, EN_SELCHANGE = 0x702, EN_LINK = 0x70B,
};
enum : DWORD {
    ES_MULTILINE = 0x4, ES_AUTOVSCROLL = 0x40, ES_AUTOHSCROLL = 0x80, ES_NOHIDESEL = 0x100, ES_READONLY = 0x800, ES_WANTRETURN = 0x1000,
    ES_DISABLENOSCROLL = 0x2000, ES_SAVESEL = 0x8000, ES_SELECTIONBAR = 0x01000000, ES_VERTICAL = 0x00400000,
    WS_VSCROLL = 0x00200000, WS_HSCROLL = 0x00100000, WS_VISIBLE_ = 0x10000000,
};
enum : DWORD { ECO_AUTOWORDSELECTION = 0x1, ECO_STYLES = ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_NOHIDESEL | ES_READONLY | ES_WANTRETURN | ES_SAVESEL | ES_SELECTIONBAR | ES_VERTICAL };
enum : DWORD {
    CFM_BOLD = 0x1, CFM_ITALIC = 0x2, CFM_UNDERLINE = 0x4, CFM_STRIKEOUT = 0x8, CFM_PROTECTED = 0x10, CFM_LINK = 0x20, CFM_SMALLCAPS = 0x40,
    CFM_ALLCAPS = 0x80, CFM_HIDDEN = 0x100, CFM_OUTLINE = 0x200, CFM_SHADOW = 0x400, CFM_EMBOSS = 0x800, CFM_IMPRINT = 0x1000, CFM_DISABLED = 0x2000,
    CFM_REVISED = 0x4000, CFM_REVAUTHOR = 0x8000, CFM_SUBSCRIPT = 0x30000, CFM_ANIMATION = 0x40000, CFM_STYLE = 0x80000, CFM_KERNING = 0x100000,
    CFM_SPACING = 0x200000, CFM_WEIGHT = 0x400000, CFM_UNDERLINETYPE = 0x800000, CFM_LCID = 0x2000000, CFM_BACKCOLOR = 0x4000000,
    CFM_CHARSET = 0x8000000, CFM_OFFSET = 0x10000000, CFM_FACE = 0x20000000, CFM_COLOR = 0x40000000, CFM_SIZE = 0x80000000,
    CFM_EFFECTS = CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | CFM_COLOR | CFM_STRIKEOUT | CFM_PROTECTED | CFM_LINK,
    CFM_ALL = CFM_EFFECTS | CFM_SIZE | CFM_FACE | CFM_OFFSET | CFM_CHARSET,
    CFM_EFFECTS2 = CFM_EFFECTS | CFM_DISABLED | CFM_SMALLCAPS | CFM_ALLCAPS | CFM_HIDDEN | CFM_OUTLINE | CFM_SHADOW | CFM_EMBOSS | CFM_IMPRINT |
                   CFM_REVISED | CFM_SUBSCRIPT | CFM_BACKCOLOR,
    CFM_ALL2 = CFM_ALL | CFM_EFFECTS2 | CFM_BACKCOLOR | CFM_LCID | CFM_UNDERLINETYPE | CFM_WEIGHT | CFM_REVAUTHOR | CFM_SPACING | CFM_KERNING |
               CFM_STYLE | CFM_ANIMATION,
    /* the effect bits a CHARFORMAT's dwEffects carries */
    CFE_MASK2 = (CFM_EFFECTS2 & ~(CFM_COLOR | CFM_BACKCOLOR)) | CFE_AUTOCOLOR | CFE_AUTOBACKCOLOR,
};
enum : DWORD {
    PFM_STARTINDENT = 0x1, PFM_RIGHTINDENT = 0x2, PFM_OFFSET = 0x4, PFM_ALIGNMENT = 0x8, PFM_TABSTOPS = 0x10, PFM_NUMBERING = 0x20,
    PFM_SPACEBEFORE = 0x40, PFM_SPACEAFTER = 0x80, PFM_LINESPACING = 0x100, PFM_STYLE = 0x400, PFM_BORDER = 0x800, PFM_SHADING = 0x1000,
    PFM_NUMBERINGSTYLE = 0x2000, PFM_NUMBERINGTAB = 0x4000, PFM_NUMBERINGSTART = 0x8000, PFM_RTLPARA = 0x10000, PFM_KEEP = 0x20000,
    PFM_KEEPNEXT = 0x40000, PFM_PAGEBREAKBEFORE = 0x80000, PFM_NOLINENUMBER = 0x100000, PFM_NOWIDOWCONTROL = 0x200000, PFM_DONOTHYPHEN = 0x400000,
    PFM_SIDEBYSIDE = 0x800000, PFM_TABLE = 0x40000000, PFM_TABLEROWDELIMITER = 0x10000000, PFM_OFFSETINDENT = 0x80000000,
    PFM_ALL = PFM_STARTINDENT | PFM_RIGHTINDENT | PFM_OFFSET | PFM_ALIGNMENT | PFM_TABSTOPS | PFM_NUMBERING | PFM_OFFSETINDENT | PFM_RTLPARA,
    PFM_EFFECTS = PFM_RTLPARA | PFM_KEEP | PFM_KEEPNEXT | PFM_TABLE | PFM_PAGEBREAKBEFORE | PFM_NOLINENUMBER | PFM_NOWIDOWCONTROL | PFM_DONOTHYPHEN |
                  PFM_SIDEBYSIDE | PFM_TABLEROWDELIMITER,
    PFM_ALL2 = PFM_ALL | PFM_EFFECTS | PFM_SPACEBEFORE | PFM_SPACEAFTER | PFM_LINESPACING | PFM_STYLE | PFM_SHADING | PFM_BORDER | PFM_NUMBERINGTAB |
               PFM_NUMBERINGSTART | PFM_NUMBERINGSTYLE,
};
enum { SF_TEXT = 1, SF_RTF = 2, SF_RTFNOOBJS = 3, SF_TEXTIZED = 4, SF_UNICODE = 0x10, SF_USECODEPAGE = 0x20, SFF_PLAINRTF = 0x4000, SFF_SELECTION = 0x8000 };
enum { GT_USECRLF = 1, GT_SELECTION = 2, GT_RAWTEXT = 4, GT_NOHIDDENTEXT = 8 };
enum { GTL_USECRLF = 1, GTL_PRECISE = 2, GTL_CLOSE = 4, GTL_NUMCHARS = 8, GTL_NUMBYTES = 16 };
enum { ST_KEEPUNDO = 1, ST_SELECTION = 2, ST_NEWCHARS = 4, ST_UNICODE = 8 };
enum { SCF_SELECTION = 1, SCF_WORD = 2, SCF_ALL = 4 };
enum { TM_PLAINTEXT = 1, TM_RICHTEXT = 2, TM_SINGLELEVELUNDO = 4, TM_MULTILEVELUNDO = 8, TM_SINGLECODEPAGE = 16, TM_MULTICODEPAGE = 32 };
enum { SB_LINEUP = 0, SB_LINEDOWN = 1, SB_PAGEUP = 2, SB_PAGEDOWN = 3, SB_THUMBPOSITION = 4, SB_THUMBTRACK = 5, SB_TOP = 6, SB_BOTTOM = 7, SB_ENDSCROLL = 8 };
constexpr LRESULT E_INVALIDARG_ = (LRESULT)(LONG)0x80070057;
constexpr LRESULT E_UNEXPECTED_ = (LRESULT)(LONG)0x8000FFFF;
constexpr int COLOR_HOTLIGHT_ = 26;
constexpr int SEL_BAR_WIDTH = 8;

#pragma pack(push, 4)
struct CHARRANGE_ { LONG cpMin, cpMax; };
struct EDITSTREAM_ { DWORD_PTR cookie; DWORD error; DWORD (WINAPI *callback)(DWORD_PTR, BYTE *, LONG, LONG *); };
struct TEXTRANGE_ { CHARRANGE_ chrg; void *text; };
struct FINDTEXTEX_ { CHARRANGE_ chrg; const void *text; CHARRANGE_ found; };
struct GETTEXTEX_ { DWORD cb, flags; UINT codepage; const char *defchar; BOOL *useddef; };
struct SETTEXTEX_ { DWORD flags; UINT codepage; };
struct GETTEXTLENGTHEX_ { DWORD flags; UINT codepage; };
/* the fields are spelled out: a nested head struct would be padded to 28 bytes and move szFaceName
 * (bug: face names came back shifted by one character, empty) */
#define CF_HEAD UINT cbSize; DWORD dwMask, dwEffects; LONG yHeight, yOffset; COLORREF crTextColor; BYTE bCharSet, bPitchAndFamily
/* CHARFORMAT2 is the C++ SDK layout (it derives from CHARFORMAT, padded to 4): wWeight at 60 (A) / 92 (W). The C SDK
 * header puts it 2 bytes earlier; Windows reads the C++ offsets (bug: a C++ caller's CFM_WEIGHT read the padding) */
#define CF2_FIELDS WORD pad_, wWeight; SHORT sSpacing; COLORREF crBackColor; DWORD lcid, dwReserved; SHORT sStyle; WORD wKerning; BYTE bUnderlineType, bAnimation, bRevAuthor, bUnderlineColor
struct CHARFORMAT_HEAD { CF_HEAD; };
struct CHARFORMATW_ { CF_HEAD; WCHAR face[32]; };
struct CHARFORMATA_ { CF_HEAD; char face[32]; };
struct CHARFORMAT2W_ { CF_HEAD; WCHAR face[32]; CF2_FIELDS; };
struct CHARFORMAT2A_ { CF_HEAD; char face[32]; CF2_FIELDS; };
struct PARAFORMAT2_ {
    UINT cbSize; DWORD dwMask; WORD wNumbering, wEffects; LONG dxStartIndent, dxRightIndent, dxOffset; WORD wAlignment; SHORT cTabCount; LONG rgxTabs[32];
    LONG dySpaceBefore, dySpaceAfter, dyLineSpacing; SHORT sStyle; BYTE bLineSpacingRule, bOutlineLevel;
    WORD wShadingWeight, wShadingStyle, wNumberingStart, wNumberingStyle, wNumberingTab, wBorderSpace, wBorderWidth, wBorders;
};
struct ENLINK_ { NMHDR_ hdr; UINT msg; WPARAM wParam; LPARAM lParam; CHARRANGE_ chrg; };
struct MSGFILTER_ { NMHDR_ hdr; UINT msg; WPARAM wParam; LPARAM lParam; };
struct SELCHANGE_ { NMHDR_ hdr; CHARRANGE_ chrg; WORD seltyp; };
struct REQRESIZE_ { NMHDR_ hdr; RECT rc; };
#pragma pack(pop)
static_assert(offsetof(CHARFORMATW_, face) == 26 && offsetof(CHARFORMAT2W_, wWeight) == 92 && offsetof(CHARFORMAT2A_, wWeight) == 60 &&
              offsetof(CHARFORMAT2W_, crBackColor) == 96 && offsetof(CHARFORMAT2W_, bUnderlineType) == 112, "CHARFORMAT offsets");
static_assert(sizeof(CHARFORMATA_) == 60 && sizeof(CHARFORMATW_) == 92 && sizeof(CHARFORMAT2A_) == 84 && sizeof(CHARFORMAT2W_) == 116, "CHARFORMAT layout");
static_assert(sizeof(PARAFORMAT2_) == 188, "PARAFORMAT2 layout");
TT_ASSERT64(sizeof(EDITSTREAM_) == 20 && sizeof(ENLINK_) == 52 && sizeof(GETTEXTEX_) == 28, "pack(4) layouts");
constexpr UINT PARAFORMAT_SIZE = 156;

struct LOGFONTW_ { LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight; BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily; WCHAR lfFaceName[32]; };

struct font_info { HANDLE font = nullptr; int ascent = 0, descent = 0, raise = 0; int zoom_key = 0; };
struct line {
    int start, end;          /* [start, end): the characters, the paragraph mark or line break included */
    int y, h, ascent;        /* document coordinates (pixels) */
    int width;               /* the right edge of the text */
    bool para_first;
    std::u16string label;    /* the bullet or number of a paragraph's first line */
    int label_x; uint16_t label_cf;
};
struct re_ole_item {
    GUID clsid = {};
    tt::IUnknown *poleobj = nullptr;
    tt::IUnknown *pstg = nullptr;
    tt::IUnknown *polesite = nullptr;
    LONG cx = 0, cy = 0;
    DWORD dvaspect = 1, flags = 0, user = 0;
};
struct re_ole_entry {
    LONG ref = 1;
    re_ole_item item;
};
enum undo_kind : uint8_t { UNDO_RANGE = 0, UNDO_FULL = 1 };
struct undo_rec {
    undo_kind kind = UNDO_RANGE;
    int pos = 0, new_len = 0;      /* UNDO_RANGE: [pos, pos + new_len) currently in doc -> replaced with old_* */
    std::u16string old_text;
    std::vector<uint16_t> old_cf, old_pf;
    uint16_t old_end_cf = 0, old_end_pf = 0;
    doc full_doc;                  /* UNDO_FULL: whole-document replacement (set_document) */
    int anchor = 0, caret = 0;
    std::vector<re_ole_entry *> ole_objs;
    undo_rec() = default;
    undo_rec(undo_rec &&) = default;
    undo_rec &operator=(undo_rec &&) = default;
    undo_rec(const undo_rec &) = delete;
    undo_rec &operator=(const undo_rec &) = delete;
};

struct re {
    uint32_t refs = 1;             /* tt::CtlRef pins it across guest callbacks (no base: text_services needs offsetof) */
    bool dead = false;             /* after WM_NCDESTROY */
    HWND hwnd = nullptr;
    HWND parent = nullptr;         /* CREATESTRUCT.hwndParent: notifications and dialog keys go there even after SetParent */
    int version = 2;               /* 1: riched32's RichEdit, 2: riched20, 4: msftedit */
    doc d;
    int anchor = 0, caret = 0;     /* the selection: 0..length + 1 */
    CF def_cf;                     /* SCF_DEFAULT */
    PF def_pf;
    CF ins_cf;                     /* the format typed text gets */
    DWORD event_mask = 0;
    bool auto_url = false;
    bool modified = false;
    long limit = 32767;
    bool sys_bk = true; COLORREF bk = 0xFFFFFF;
    HANDLE font = nullptr;         /* WM_SETFONT */
    /* layout */
    bool dirty = true;
    uint32_t layout_gen = 0;
    bool redraw = true, scroll_dirty = false;
    tt_window *scroll_dirty_win = nullptr;
    uint8_t scroll_caret_pending = 0;   /* 0: none, 1: auto-scroll if focused, 2: unconditional explicit scroll (EM_SETSEL) */
    std::vector<line> lines;
    std::vector<int> xs, cw;       /* per character: left edge (document x) and width */
    int doc_h = 0, doc_w = 0, doc_w_raw = 0;
    int layout_width = -1;
    std::vector<font_info> fonts;  /* per character format index */
    int dpi = 96;
    int yscroll = 0, xscroll = 0;
    bool focused = false, hidesel = false;
    bool dragging = false, drag_words = false; int drag_anchor = 0, drag_anchor_end = 0;
    int zoom_num = 0, zoom_den = 0;
    bool no_wrap_device = false;   /* EM_SETTARGETDEVICE(0, 1) */
    bool target_set = false;
    RECT user_rect = {}; bool use_user_rect = false;
    int lmargin = 0, rmargin = 0;
    DWORD options = 0;             /* ECO_*: from the creation style; EM_SETOPTIONS changes the style too, not the reverse */
    bool want_vscroll = false, want_hscroll = false, no_wrap_v1 = false, no_wrap_init = false;
    bool vscroll_shown = false, vscroll_ever_set = false;
    WCHAR password_char = 0;
    std::deque<undo_rec> undo, redo;
    int undo_limit = 100;
    bool undo_disabled = false, undo_suspended = false;
    bool last_undo_status = false, last_redo_status = false, undo_fresh = true;
    bool typing = false;
    int text_mode = TM_RICHTEXT | TM_MULTILEVELUNDO | TM_MULTICODEPAGE;
    void *wordbreak = nullptr;
    bool dialog_mode = false;
    int goal_x = -1;               /* Up/Down keep this column */
    bool in_notify = false, in_relayout = false;
    int link_pressed = -1;
    bool windowless = false;
    DWORD wl_props = 0;            /* TXTBIT_* for windowless ITextServices */
    /* OLE / TOM state */
    std::vector<re_ole_entry *> ole_objs; /* 1-to-1 with 0xFFFC chars in d.text (nullptr = empty slot) */
    std::vector<int> ole_pos;             /* sorted character positions of 0xFFFC chars, 1-to-1 with ole_objs */
    tt::IUnknown *ole_cb = nullptr;      /* EM_SETOLECALLBACK */
    tt::IUnknown *msg_filter = nullptr;  /* ITextDocument2Old::AttachMsgFilter */
    void *ole_host = nullptr;            /* windowed EM_GETOLEINTERFACE owner */
    void *tom_sel = nullptr;             /* cached ITextSelection */
    std::vector<void *> tom_children;    /* live TOM/site objects to detach on destroy */
    int freeze_count = 0;
    HANDLE doc_file = (HANDLE)(INT_PTR)-1; /* ITextDocument::Open held share-locked file */
    /* EM_FORMATRANGE -> EM_DISPLAYBAND cached page band */
    bool has_band = false;
    HDC band_hdc = nullptr, band_hdc_target = nullptr;
    RECT band_rc = {};
    int band_cp_start = 0;
};

void re_ole_release_item(re_ole_item &it)
{
    tt::IUnknown *o = it.poleobj, *s = it.pstg, *site = it.polesite;
    it.poleobj = it.pstg = it.polesite = nullptr;
    auto rel = [](void *p) { if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall app; ((tt::IUnknown *)p)->Release(); } };
    tt::UnwindUndo site_u(site, rel);
    tt::UnwindUndo s_u(s, rel);
    rel(o);
    s_u.end(); rel(s);
    site_u.end(); rel(site);
}
void re_ole_entry_addref(re_ole_entry *en) { if (en) en->ref++; }
void re_ole_entry_drop(re_ole_entry *en, std::vector<re_ole_item> &dead)
{
    if (en && --en->ref == 0) {
        dead.push_back(en->item);
        delete en;
    }
}
void re_ole_entry_release_now(void *p)
{
    auto *en = static_cast<re_ole_entry *>(p);
    if (en && --en->ref == 0) {
        re_ole_item it = en->item;
        delete en;
        re_ole_release_item(it);
    }
}
void re_ole_detach_vec(std::vector<re_ole_entry *> &v, std::vector<re_ole_item> &dead)
{
    auto old = std::move(v);
    v.clear();
    for (re_ole_entry *en : old) re_ole_entry_drop(en, dead);
}
void re_ole_detach_snaps(std::deque<undo_rec> &snaps, std::vector<re_ole_item> &dead)
{
    auto old = std::move(snaps);
    snaps.clear();
    for (auto &s : old) re_ole_detach_vec(s.ole_objs, dead);
}
void re_ole_release_items(std::vector<re_ole_item> &dead)
{
    auto local = std::move(dead);
    dead.clear();
    for (auto &it : local) re_ole_release_item(it);
}
struct DeadOleGuard {
    std::vector<re_ole_item> *heap_items;
    std::vector<re_ole_item> fallback;
    tt::UnwindUndo guard;
    static void drain(std::vector<re_ole_item> &v)
    {
        while (!v.empty()) {
            re_ole_item it = v.back();
            v.pop_back();
            re_ole_release_item(it);
        }
    }
    static void cleanup(void *p)
    {
        auto *v = static_cast<std::vector<re_ole_item> *>(p);
        if (!v) return;
        tt::UnwindUndo retry(v, cleanup);
        drain(*v);
        retry.end();
        delete v;
    }
    __attribute__((always_inline)) DeadOleGuard()
        : heap_items(new (std::nothrow) std::vector<re_ole_item>()),
          guard(heap_items, cleanup) {}
    std::vector<re_ole_item> &vec() { return heap_items ? *heap_items : fallback; }
    __attribute__((always_inline)) void flush()
    {
        guard.end();
        if (heap_items) { auto *v = heap_items; heap_items = nullptr; cleanup(v); }
        else drain(fallback);
    }
    __attribute__((always_inline)) ~DeadOleGuard() { flush(); }
    DeadOleGuard(const DeadOleGuard &) = delete;
    DeadOleGuard &operator=(const DeadOleGuard &) = delete;
};
void re_ole_clear_undo(re *e, std::vector<re_ole_item> *dead_out = nullptr)
{
    std::vector<re_ole_item> local_dead;
    auto &dead = dead_out ? *dead_out : local_dead;
    re_ole_detach_snaps(e->undo, dead);
    re_ole_detach_snaps(e->redo, dead);
    if (!dead_out) re_ole_release_items(local_dead);
}
void re_ole_trim_undo(re *e)
{
    std::vector<re_ole_item> dead;
    while ((int)e->undo.size() > e->undo_limit) {
        re_ole_detach_vec(e->undo.front().ole_objs, dead);
        e->undo.pop_front();
    }
    re_ole_release_items(dead);
}
LRESULT re_get_ole_interface(re *e, void **out);
void re_ole_cleanup(re *e);
BOOL re_ole_set_callback(re *e, void *cb);
LRESULT re_selection_type(re *e);
void tom_on_replace(re *e, int lo, int hi, int ins_len);
void re_ole_draw(re *e, HDC dc, int char_idx, int x, int y);

/* the kind dispatch hands our procedure its messages in: the class's, not the window's (IsWindowUnicode), which a program
 * changes when it subclasses the control with the other API (bug: the text was cut after the first character) */
LRESULT WINAPI re20_proc(HWND h, UINT m, WPARAM wp, LPARAM lp);
bool unicode_window(HWND h) { tt_window *w = tt_window_get(h); return !w || tt_user32::runtime_takes_unicode(w, (const void *)re20_proc, w->cls ? w->cls->unicode : w->proc_unicode, 0x000C /* WM_SETTEXT */); }
bool multiline(HWND h) { return !h || (style_of(h) & ES_MULTILINE) != 0; }
bool is_multiline(const re *e) { return e->windowless ? (e->wl_props & 2 /* TXTBIT_MULTILINE */) != 0 : multiline(e->hwnd); }
bool readonly(const re *e) { return (e->options & ES_READONLY) != 0; }
int len(re *e) { return e->d.size(); }
int sel_lo(re *e) { return std::min(e->anchor, e->caret); }
int sel_hi(re *e) { return std::max(e->anchor, e->caret); }

/* ------------------------------------------------------------------ text helpers */

/* plain text as the document stores it: "\r\n" and "\n" become '\r', "\r\r\n" a space;
 * RichEdit 1.0 (version == 1) stores multiline text verbatim without EOL normalization. */
std::u16string normalize(const std::u16string &s, bool single_line, bool verbatim_v1 = false)
{
    if (verbatim_v1) {
        if (!single_line) return s;
        size_t cut = s.find_first_of(u"\r\n");
        return cut == std::u16string::npos ? s : s.substr(0, cut);
    }
    std::u16string o;
    o.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++) {
        char16_t c = s[i];
        if (c == u'\r') {
            if (i + 2 < s.size() + 0 && s[i + 1] == u'\r' && s[i + 2] == u'\n') { o.push_back(u' '); i += 2; continue; }
            if (i + 1 < s.size() && s[i + 1] == u'\n') i++;
            o.push_back(u'\r');
        } else if (c == u'\n') o.push_back(u'\r');
        else o.push_back(c);
    }
    if (single_line) { size_t cut = o.find(u'\r'); if (cut != std::u16string::npos) o.resize(cut); }
    return o;
}
std::u16string from_param(re *e, const void *p)
{
    if (!p) return u"";
    size_t n = 0;
    if (unicode_window(e->hwnd)) {
        if (!tt_peek_len((const WCHAR *)p, &n)) return u"";
        return std::u16string((const char16_t *)p, n);
    }
    if (!tt_peek_len((const char *)p, &n)) return u"";
    return cp_decode(0, (const char *)p, n);
}
/* copy to a caller's buffer of n characters of the window's character set; a "\r\n" is never
 * split; the characters (bytes) copied */
int copy_out(re *e, const std::u16string &s, void *buf, long n, bool ansi)
{
    (void)e;
    if (!buf || n <= 0) return 0;
    if (!ansi) {
        long k = std::min((long)s.size(), n - 1);
        if (k > 0 && k < (long)s.size() && s[(size_t)k - 1] == u'\r' && s[(size_t)k] == u'\n') k--;
        if (!tt_mem_writable(buf, (size_t)(k + 1) * 2)) return 0;
        if (k && !tt_probe_poke_copy(buf, s.data(), (size_t)k * 2)) return 0;
        WCHAR nul = 0;
        if (!tt_probe_poke_copy((WCHAR *)buf + k, &nul, sizeof(nul))) return 0;
        return (int)k;
    }
    std::string a = cp_encode(0, s);
    long k = std::min((long)a.size(), n - 1);
    if (k > 0 && k < (long)a.size() && a[(size_t)k - 1] == '\r' && a[(size_t)k] == '\n') k--;
    if (tt_cp_is_utf8(tt_acp)) { while (k > 0 && k < (long)a.size() && ((unsigned char)a[(size_t)k] & 0xC0) == 0x80) k--; }   /* no split UTF-8 sequences */
    else if (k < (long)a.size()) {   /* nor double-byte characters */
        long b = 0;
        for (const char *q = a.c_str(); *q; ) { const char *nx = tt_cp_next_char(tt_acp, q); if (nx - a.c_str() > k) break; b = (long)(nx - a.c_str()); q = nx; }
        k = b;
    }
    if (!tt_mem_writable(buf, (size_t)(k + 1))) return 0;
    if (k && !tt_probe_poke_copy(buf, a.data(), (size_t)k)) return 0;
    char nul = 0;
    if (!tt_probe_poke_copy((char *)buf + k, &nul, 1)) return 0;
    return (int)k;
}
std::u16string range_text(re *e, int from, int to, bool use_crlf, bool final_mark, bool no_hidden = false, bool obj_to_space = false)
{
    int n = len(e);
    if (from < 0) from = 0;
    bool fm = final_mark && to > n;
    if (to > n) to = n;
    bool expand_crlf = use_crlf && e->version != 1;
    std::u16string s;
    for (int i = from; i < to; i++) {
        if (no_hidden && (e->d.char_cf(i).effects & CFE_HIDDEN)) continue;
        char16_t c = e->d.text[(size_t)i];
        if (obj_to_space && c == 0xFFFC) c = u' ';
        s.push_back(c);
        if (c == u'\r' && expand_crlf) s.push_back(u'\n');
    }
    if (fm && is_multiline(e)) { s.push_back(u'\r'); if (use_crlf || e->version == 1) s.push_back(u'\n'); }
    return s;
}

/* ------------------------------------------------------------------ fonts and metrics */

int twips_to_px(re *e, long t)
{
    long long v = (long long)t * e->dpi;
    if (e->zoom_num > 0 && e->zoom_den > 0) {
        long long m;  // num can reach 2^31; the ratio is capped at 64, so dividing first cannot overflow
        v = __builtin_mul_overflow(v, (long long)e->zoom_num, &m) ? v / e->zoom_den * e->zoom_num : m / e->zoom_den;
    }
    return (int)(v >= 0 ? (v + 720) / 1440 : (v - 720) / 1440);
}
void free_fonts(re *e)
{
    UI("gdi32", DeleteObject, BOOL (WINAPI *)(HANDLE));
    for (auto &f : e->fonts) if (f.font) DeleteObject_(f.font);
    e->fonts.clear();
}
const font_info &font_for(re *e, HDC dc, uint16_t cfi)
{
    if (cfi >= e->fonts.size()) e->fonts.resize(e->d.cfs.size() > (size_t)cfi + 1 ? e->d.cfs.size() : (size_t)cfi + 1);
    font_info &fi = e->fonts[cfi];
    if (fi.font) return fi;
    UI("gdi32", CreateFontIndirectW, HANDLE (WINAPI *)(const LOGFONTW_ *));
    UI("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, TEXTMETRICW_ *));
    const CF &c = e->d.cfs[cfi];
    LOGFONTW_ lf = {};
    int px = twips_to_px(e, c.height);
    if (c.effects & (CFE_SUBSCRIPT | CFE_SUPERSCRIPT)) px = px * 2 / 3;
    lf.lfHeight = -(px > 0 ? px : 1);
    lf.lfWeight = (c.effects & CFE_BOLD) ? std::max<LONG>(700, c.weight) : (c.weight ? c.weight : 400);
    if (!(c.effects & CFE_BOLD) && c.weight >= 600) lf.lfWeight = 400;
    lf.lfItalic = (c.effects & CFE_ITALIC) != 0;
    lf.lfUnderline = (c.effects & (CFE_UNDERLINE | CFE_LINK)) != 0;
    lf.lfStrikeOut = (c.effects & CFE_STRIKEOUT) != 0;
    lf.lfCharSet = c.charset;
    lf.lfQuality = 5;   /* CLEARTYPE_QUALITY */
    std::u16string face = interned(c.face);
    if (face.empty()) face = u"System";
    for (size_t i = 0; i < 31 && i < face.size(); i++) lf.lfFaceName[i] = face[i];
    fi.font = CreateFontIndirectW_(&lf);
    gdi g(dc);
    HANDLE old = g.select(fi.font);
    TEXTMETRICW_ tm = {};
    GetTextMetricsW_(dc, &tm);
    g.select(old);
    fi.ascent = tm.tmAscent > 0 ? (int)tm.tmAscent : px;
    fi.descent = tm.tmDescent >= 0 ? (int)tm.tmDescent : 0;
    int off = twips_to_px(e, c.offset);
    if (c.effects & CFE_SUPERSCRIPT) off += fi.ascent / 2;
    if (c.effects & CFE_SUBSCRIPT) off -= fi.descent;
    fi.raise = off;
    return fi;
}

/* ------------------------------------------------------------------ layout */

RECT format_rect(re *e)
{
    RECT r;
    if (e->use_user_rect) return e->user_rect;
    client_rect(e->hwnd, &r);
    if (exstyle_of(e->hwnd) & 0x200 /* WS_EX_CLIENTEDGE */) r.top += 1;
    r.left += 1 + e->lmargin; r.right -= 1 + e->rmargin;
    return r;
}
bool wraps(re *e)
{
    if (!is_multiline(e)) return false;
    if (e->target_set) return !e->no_wrap_device;
    if (e->windowless) return (e->wl_props & 0x400 /* TXTBIT_WORDWRAP */) != 0;
    if (e->version == 1) return !e->no_wrap_v1;
    return !e->no_wrap_init;
}
std::u16string number_text(int n)
{
    std::u16string s;
    char buf[16];
    snprintf(buf, sizeof buf, "%d", n);
    for (char *p = buf; *p; p++) s.push_back((char16_t)*p);
    return s;
}
std::u16string to_letters(int n, bool upper)
{
    std::u16string s;
    while (n > 0) { n--; s.insert(s.begin(), (char16_t)((upper ? 'A' : 'a') + n % 26)); n /= 26; }
    return s;
}
std::u16string to_roman(int n, bool upper)
{
    static const struct { int v; const char *s; } t[] = { { 1000, "m" }, { 900, "cm" }, { 500, "d" }, { 400, "cd" }, { 100, "c" }, { 90, "xc" },
        { 50, "l" }, { 40, "xl" }, { 10, "x" }, { 9, "ix" }, { 5, "v" }, { 4, "iv" }, { 1, "i" } };
    std::u16string s;
    for (auto &x : t) while (n >= x.v) { for (const char *p = x.s; *p; p++) s.push_back((char16_t)(upper ? tt_ascii_toupper((unsigned char)*p) : (unsigned char)*p)); n -= x.v; }
    return s;
}
std::u16string para_label(const PF &f, int index)
{
    if (f.numbering == PFN_BULLET) { std::u16string l = f.label ? interned(f.label) : u""; return l.empty() ? std::u16string(1, (char16_t)0x2022) : l; }
    if (!f.numbering) return f.label ? interned(f.label) : u"";
    int n = f.numstart + index;
    std::u16string s;
    switch (f.numbering) {
    case PFN_ARABIC: s = number_text(n); break;
    case PFN_LCLETTER: s = to_letters(n, false); break;
    case PFN_UCLETTER: s = to_letters(n, true); break;
    case PFN_LCROMAN: s = to_roman(n, false); break;
    case PFN_UCROMAN: s = to_roman(n, true); break;
    default: s = number_text(n); break;
    }
    switch (f.numstyle & 0xF00) {
    case PFNS_PARENS: return u"(" + s + u")";
    case PFNS_PERIOD: return s + u".";
    case PFNS_PLAIN: case PFNS_NONUMBER: return s;
    default: return s + u")";
    }
}
bool is_space(char16_t c) { return c == u' ' || c == 0x3000; }

/* RichEdit 1.0 line break length starting at i (0 if text[i] does not start a line break). */
int v1_break_len(const std::u16string &text, int i)
{
    int n = (int)text.size();
    if (i < 0 || i >= n) return 0;
    char16_t c = text[(size_t)i];
    if (c == u'\n') return 1;
    if (c != u'\r') return 0;
    int k = 0;
    while (i + k < n && text[(size_t)(i + k)] == u'\r') k++;
    if (i + k < n && text[(size_t)(i + k)] == u'\n') {
        if (k == 1) return 2;
        if (k == 2) return 3;
        return 1;
    }
    return (i + 1 < n) ? 1 : 0;
}

void layout(re *e)
{
    if (!e->dirty) return;
    window_dc wdc(e->hwnd, false);
    HDC dc = wdc.dc;
    if (!dc) return;
    UI("gdi32", GetDeviceCaps, int (WINAPI *)(HDC, int));
    UI("gdi32", GetTextExtentExPointW, BOOL (WINAPI *)(HDC, LPCWSTR, int, int, int *, int *, SIZE *));
    int dpi = GetDeviceCaps_(dc, 90 /* LOGPIXELSY */);
    if (dpi <= 0) dpi = 96;
    if (dpi != e->dpi) { e->dpi = dpi; free_fonts(e); }
    e->dirty = false;
    e->layout_gen++;
    gdi g(dc);
    HANDLE old = g.select(default_font());
    RECT fr = format_rect(e);
    int width = std::max(1, (int)(fr.right - fr.left));
    bool wrap = wraps(e);
    e->layout_width = width;
    doc &d = e->d;
    int n = d.size();
    e->xs.assign((size_t)n + 1, 0);
    e->cw.assign((size_t)n + 1, 0);
    e->lines.clear();
    /* character widths per run of one format */
    std::vector<int> dx;
    for (int i = 0; i < n;) {
        uint16_t f = d.cf[(size_t)i];
        int j = i;
        while (j < n && d.cf[(size_t)j] == f && d.text[(size_t)j] != u'\t' && d.text[(size_t)j] != u'\r' && d.text[(size_t)j] != u'\n' && d.text[(size_t)j] != 0x0B) j++;
        if (j == i) { j = i + 1; e->cw[(size_t)i] = 0; i = j; continue; }
        const CF &c = d.cfs[f];
        if (c.effects & CFE_HIDDEN) { for (int k = i; k < j; k++) e->cw[(size_t)k] = 0; i = j; continue; }
        const font_info &fi = font_for(e, dc, f);
        g.select(fi.font);
        std::u16string s = d.text.substr((size_t)i, (size_t)(j - i));
        if (c.effects & (CFE_ALLCAPS | CFE_SMALLCAPS)) for (auto &ch : s) ch = (char16_t)tt_upcase16_hot(ch);
        dx.assign(s.size(), 0);
        SIZE sz = {};
        int fit = 0;
        GetTextExtentExPointW_(dc, (LPCWSTR)s.c_str(), (int)s.size(), 0x7FFFFFFF, &fit, dx.data(), &sz);
        int prev = 0;
        for (size_t k = 0; k < s.size(); k++) { e->cw[(size_t)i + k] = dx[k] - prev; prev = dx[k]; }
        i = j;
    }
    int y = 0, maxw = 0, maxw_raw = 0;
    int ps = 0;
    int para_index = 0;          /* numbering: position in a run of numbered paragraphs */
    const PF *prev_pf = nullptr;
    while (true) {
        int pe = ps, blen = 0;
        if (e->version == 1) {
            while (pe < n && (blen = v1_break_len(d.text, pe)) == 0) pe++;
        } else {
            while (pe < n && d.text[(size_t)pe] != u'\r') pe++;
            blen = (pe < n) ? 1 : 0;
        }
        const PF &f = d.para_pf(pe);
        if (f.numbering > PFN_BULLET && prev_pf && prev_pf->numbering == f.numbering && prev_pf->numstart == f.numstart) para_index++;
        else para_index = 0;
        prev_pf = &f;
        int start_px = twips_to_px(e, f.start), off_px = twips_to_px(e, f.offset), right_px = twips_to_px(e, f.right);
        int avail = width - right_px;
        std::u16string label = para_label(f, para_index);
        uint16_t label_cf = ps < n ? d.cf[(size_t)ps] : d.end_cf;
        int label_w = 0;
        if (!label.empty()) {
            const font_info &fi = font_for(e, dc, label_cf);
            g.select(fi.font);
            label_w = g.width(label);
        }
        {
            int rw = start_px;
            for (int k = ps; k < pe; k++) rw += e->cw[(size_t)k];
            maxw_raw = std::max(maxw_raw, rw);
        }
        y += twips_to_px(e, f.before);
        int ls = ps;
        bool first = true, after_vt = false;
        do {
            int indent = first ? start_px : start_px + off_px;
            if (first && !label.empty()) {
                int tab = f.numtab ? twips_to_px(e, f.numtab) : 0;
                int text_x = std::max(start_px + label_w + 4, start_px + std::max(tab, off_px));
                indent = text_x;
            }
            if (indent < 0) indent = 0;
            int x = indent, i = ls, last_break = -1, le;
            for (;; i++) {
                if (i >= pe) { le = pe < n ? pe + blen : n; break; }
                char16_t ch = d.text[(size_t)i];
                if (ch == 0x0B) { e->xs[(size_t)i] = x; e->cw[(size_t)i] = 0; le = i + 1; break; }
                int w = e->cw[(size_t)i];
                if (ch == u'\t') {
                    int tx = -1;
                    for (int t = 0; t < f.ntabs; t++) { int p = twips_to_px(e, f.tabs[t]); if (p > x) { tx = p; break; } }
                    if (tx < 0) { int step = twips_to_px(e, 720); if (step <= 0) step = 48; tx = (x / step + 1) * step; }
                    w = tx - x;
                    e->cw[(size_t)i] = w;
                }
                if (wrap && i > ls && x + w > avail && !is_space(ch)) {
                    le = last_break > ls ? last_break : i;
                    break;
                }
                e->xs[(size_t)i] = x;
                x += w;
                if (is_space(ch) || ch == u'\t' || ch == u'-') last_break = i + 1;
            }
            /* the paragraph mark sits at the end of the line */
            if (le == pe + blen || (le == n && pe == n)) {
                int b_end = std::min(pe + std::max(blen, 1), n + 1);
                for (int k = pe; k < b_end; k++) { e->xs[(size_t)k] = x; e->cw[(size_t)k] = 0; }
            }
            /* metrics */
            int asc = 0, desc = 0;
            for (int k = ls; k < le && k < n; k++) {
                if (d.cfs[d.cf[(size_t)k]].effects & CFE_HIDDEN) continue;
                const font_info &fi = font_for(e, dc, d.cf[(size_t)k]);
                asc = std::max(asc, fi.ascent + std::max(0, fi.raise));
                desc = std::max(desc, fi.descent + std::max(0, -fi.raise));
            }
            if (!asc && !desc) {
                uint16_t mc = pe < n ? d.cf[(size_t)pe] : (ls < n ? d.cf[(size_t)ls] : d.end_cf);
                const font_info &fi = font_for(e, dc, mc);
                asc = fi.ascent; desc = fi.descent;
            }
            int h = asc + desc;
            switch (f.rule) {
            case 1: h = h * 3 / 2; break;
            case 2: h *= 2; break;
            case 3: h = std::max(h, twips_to_px(e, f.spacing)); break;
            case 4: h = std::max(1, twips_to_px(e, f.spacing)); break;
            case 5: if (f.spacing > 0) h = std::max(1, (int)std::min<int64_t>((int64_t)h * f.spacing / 20, 0x100000)); break;
            }
            /* alignment: trailing spaces hang */
            int text_end = le;
            while (text_end > ls && (text_end > n || text_end - 1 >= n || d.text[(size_t)text_end - 1] == u'\r' || d.text[(size_t)text_end - 1] == u'\n' ||
                                     d.text[(size_t)text_end - 1] == 0x0B || is_space(d.text[(size_t)text_end - 1])))
                text_end--;
            int right = text_end > ls ? e->xs[(size_t)text_end - 1] + e->cw[(size_t)text_end - 1] : indent;
            int shift = 0;
            bool last_line = le >= pe;
            if (f.align == PFA_RIGHT) shift = avail - right;
            else if (f.align == PFA_CENTER) shift = (avail - right) / 2;
            if (shift < 0) shift = 0;
            if (f.align == PFA_JUSTIFY && !last_line && wrap) {
                int spaces = 0;
                for (int k = ls; k < text_end; k++) if (is_space(d.text[(size_t)k])) spaces++;
                int extra = avail - right;
                if (spaces && extra > 0) {
                    int seen = 0;
                    for (int k = ls; k < le && k <= n; k++) {
                        e->xs[(size_t)k] += extra * seen / spaces;
                        if (k < text_end && is_space(d.text[(size_t)k])) { seen++; e->cw[(size_t)k] += extra * seen / spaces - extra * (seen - 1) / spaces; }
                    }
                    right = avail;
                }
            }
            if (shift) for (int k = ls; k < le && k <= n; k++) e->xs[(size_t)k] += shift;
            line l = { ls, le, y, h, asc, right + shift, first, first ? label : u"", start_px + (f.align == PFA_RIGHT || f.align == PFA_CENTER ? shift : 0), label_cf };
            e->lines.push_back(l);
            maxw = std::max(maxw, right + shift);
            y += h;
            first = false;
            after_vt = le > ls && le - 1 < n && d.text[(size_t)le - 1] == 0x0B;
            ls = le;
        } while (ls < pe || (ls == pe && after_vt));
        y += twips_to_px(e, f.after);
        if (pe >= n) break;
        ps = pe + blen;
        if (ps > n) break;
    }
    if (e->lines.empty()) e->lines.push_back({ 0, 0, 0, 16, 12, 0, true, u"", 0, 0 });
    /* a document ending with a paragraph mark has an empty last line */
    e->doc_h = y;
    e->doc_w = maxw;
    e->doc_w_raw = maxw_raw;
    g.select(old);
}

static pthread_mutex_t g_dirty_scroll_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_set<tt_window *> g_dirty_scroll_wins;
void ensure_layout(re *e);
void set_scroll_dirty(re *e, bool dirty);

int line_of(re *e, int p)
{
    ensure_layout(e);
    auto &L = e->lines;
    int lo = 0, hi = (int)L.size() - 1;
    if (p >= len(e)) return hi;
    while (lo < hi) {
        int mid = (lo + hi + 1) / 2;
        if (L[(size_t)mid].start <= p) lo = mid; else hi = mid - 1;
    }
    return lo;
}
int first_visible(re *e)
{
    ensure_layout(e);
    for (size_t i = 0; i < e->lines.size(); i++) if (e->lines[i].y + e->lines[i].h > e->yscroll) return (int)i;
    return (int)e->lines.size() - 1;
}
/* the client position of the start of character p */
POINT pos_of(re *e, int p)
{
    ensure_layout(e);
    RECT fr = format_rect(e);
    int n = len(e);
    if (p > n) p = n;
    if (p < 0) p = 0;
    if (e->lines.empty() || (size_t)p >= e->xs.size()) return POINT{ fr.left - e->xscroll, fr.top - e->yscroll };
    int l = line_of(e, p);
    const line &L = e->lines[(size_t)l];
    POINT pt = { fr.left + e->xs[(size_t)p] - e->xscroll, fr.top + L.y - e->yscroll };
    return pt;
}
/* the line at a document y */
size_t line_at_y(re *e, int y)
{
    size_t li = 0;
    for (; li + 1 < e->lines.size(); li++) if (y < e->lines[li].y + e->lines[li].h) break;
    return li;
}
/* the caret position nearest to a client point */
int char_from(re *e, POINT pt)
{
    ensure_layout(e);
    RECT fr = format_rect(e);
    if (pt.y < fr.top) return e->lines[(size_t)first_visible(e)].start;
    if (pt.y > fr.bottom) {
        size_t last_li = e->lines.empty() ? 0 : e->lines.size() - 1;
        return e->lines[last_li].start;
    }
    int x = pt.x - fr.left + e->xscroll, y = pt.y - fr.top + e->yscroll;
    size_t li = line_at_y(e, y);
    const line &L = e->lines[li];
    int n = len(e);
    int last = std::min(L.end, n);
    if (L.end > L.start && L.end - 1 < n && (e->d.text[(size_t)L.end - 1] == u'\r' || e->d.text[(size_t)L.end - 1] == 0x0B)) last = L.end - 1;
    else if (li + 1 < e->lines.size() && last > L.start) last--;   /* a wrapped line: its end is the next line's start */
    for (int i = L.start; i < last; i++) {
        int x0 = e->xs[(size_t)i], w = e->cw[(size_t)i];
        if (x < x0 + w) return x < x0 + w / 2 ? i : i + 1;
    }
    return last;
}
/* the character under a client point, or -1 */
int char_under(re *e, POINT pt)
{
    ensure_layout(e);
    RECT fr = format_rect(e);
    if (pt.x < fr.left || pt.y < fr.top || pt.x >= fr.right || pt.y >= fr.bottom) return -1;
    int x = pt.x - fr.left + e->xscroll, y = pt.y - fr.top + e->yscroll;
    if (y < 0) return -1;
    size_t li = line_at_y(e, y);
    const line &L = e->lines[li];
    if (y >= L.y + L.h) return -1;
    int n = len(e);
    if (x < 0) return -1;
    for (int i = L.start; i < L.end && i < n; i++) {
        char16_t c = e->d.text[(size_t)i];
        if (c == u'\r' || c == 0x0B) break;
        if (x >= e->xs[(size_t)i] && x < e->xs[(size_t)i] + e->cw[(size_t)i]) return i;
        if (x < e->xs[(size_t)i]) return -1;
    }
    return -1;
}

/* ------------------------------------------------------------------ scrolling and painting */

/* notifications go to the window's parent (or popup owner) as of its creation: Windows' RichEdit keeps it, a later
 * SetParent or GWLP_HWNDPARENT change does not move them */
void notify_cmd(re *e, UINT code)
{
    if (e->dead || e->windowless || !e->hwnd) return;
    HWND p = e->parent;
    if (p) send(p, 0x0111, (WPARAM)(DWORD)UI_MAKELONG(id_of(e->hwnd), code), (LPARAM)e->hwnd);
}
template <class T>
LRESULT send_notify(re *e, T *nm, UINT code)
{
    static_assert(sizeof(T) >= sizeof(NMHDR_), "WM_NOTIFY struct must start with NMHDR_");
    if (e->dead || e->windowless || !e->hwnd) return 0;
    NMHDR_ *hdr = reinterpret_cast<NMHDR_ *>(nm);
    hdr->hwndFrom = e->hwnd; hdr->idFrom = id_of(e->hwnd); hdr->code = code;
    HWND p = e->parent;
    return p ? send_struct(p, 0x004E /* WM_NOTIFY */, hdr->idFrom, nm) : 0;
}
void update_scrollbars(re *e, bool force_show_v = false)
{
    layout(e);
    RECT fr = format_rect(e);
    int page = std::max(0, (int)(fr.bottom - fr.top)), wpage = std::max(0, (int)(fr.right - fr.left));
    int maxy = std::max(0, e->doc_h - page);
    if (e->yscroll > maxy) e->yscroll = maxy;
    if (e->yscroll < 0) e->yscroll = 0;
    int maxx = std::max(0, e->doc_w - wpage + 1);
    if (wraps(e)) {
        maxx = (e->version == 1 && e->want_hscroll && e->doc_w_raw > 0) ? std::max(e->doc_w_raw - wpage + 1, 64) : 0;
    }
    if (e->xscroll > maxx) e->xscroll = maxx;
    if (e->xscroll < 0) e->xscroll = 0;
    if (e->windowless || !e->hwnd) return;
    UI("user32", SetScrollInfo, int (WINAPI *)(HWND, int, const SCROLLINFO_ *, BOOL));
    UI("user32", ShowScrollBar, BOOL (WINAPI *)(HWND, int, BOOL));
    DWORD st = style_of(e->hwnd);
    bool keep = (st & ES_DISABLENOSCROLL) != 0;
    if (e->want_vscroll) {
        bool need = e->doc_h > page;
        if (need) {
            bool cur_vis = (st & WS_VSCROLL) != 0;
            if (!e->vscroll_shown || cur_vis || force_show_v) {
                e->vscroll_shown = true;
                e->vscroll_ever_set = true;
                SCROLLINFO_ si = { sizeof si, 0x7u | (keep ? 0x8u : 0u), 0, std::max(0, e->doc_h - 1), (UINT)page, e->yscroll, 0 };
                SetScrollInfo_(e->hwnd, 1, &si, TRUE);
                if (!cur_vis) ShowScrollBar_(e->hwnd, 1, TRUE);
            }
        } else if (e->vscroll_shown) {
            if (!keep) {
                e->vscroll_shown = false;
                ShowScrollBar_(e->hwnd, 1, FALSE);
            }
        }
    }
    if (e->want_hscroll) {
        SCROLLINFO_ si = { sizeof si, 0x7u | (keep ? 0x8u : 0u), 0, std::max(0, wraps(e) ? 0 : e->doc_w), (UINT)wpage, e->xscroll, 0 };
        SetScrollInfo_(e->hwnd, 0, &si, TRUE);
    }
}
void relayout(re *e)
{
    e->dirty = true;
    if (!e->windowless) set_scroll_dirty(e, true);
}
void set_yscroll(re *e, int y, bool notify, bool force_show = false)
{
    int old = e->yscroll;
    e->yscroll = y;
    update_scrollbars(e, force_show);
    if (e->yscroll != old && !e->windowless && e->hwnd) {
        invalidate(e->hwnd);
        if (notify && (e->event_mask & ENM_SCROLL)) notify_cmd(e, EN_VSCROLL);
    }
}
void set_xscroll(re *e, int x, bool notify)
{
    int old = e->xscroll;
    e->xscroll = x;
    update_scrollbars(e);
    if (e->xscroll != old && !e->windowless && e->hwnd) {
        invalidate(e->hwnd);
        if (notify && (e->event_mask & ENM_SCROLL)) notify_cmd(e, EN_HSCROLL);
    }
}
void caret_update(re *e)
{
    if (e->windowless || !e->focused) return;
    POINT p = pos_of(e, e->caret);
    UI("user32", SetCaretPos, BOOL (WINAPI *)(int, int));
    SetCaretPos_(p.x, p.y);
}
void scroll_to(re *e, int p)
{
    layout(e);
    RECT fr = format_rect(e);
    int page = fr.bottom - fr.top;
    int n = len(e);
    if (p > n) p = n;
    if (p < 0) p = 0;
    if (e->lines.empty() || (size_t)p >= e->xs.size()) return;
    const line &L = e->lines[(size_t)line_of(e, p)];
    int y = e->yscroll;
    if (L.y < y) y = L.y;
    else if (L.y + L.h > y + page) y = L.y + L.h - page;
    if (y != e->yscroll && is_multiline(e)) set_yscroll(e, y, false);
    if (!wraps(e)) {
        int x = e->xs[(size_t)p], w = fr.right - fr.left;
        int xs = e->xscroll;
        if (x < xs) xs = std::max(0, x - w / 3);
        else if (x >= xs + w) xs = x - w + w / 3;
        if (xs != e->xscroll) set_xscroll(e, xs, false);
    }
}
[[gnu::noinline]] void ensure_layout(re *e)
{
    tt_undo_left();
    if (e->in_relayout) return;
    if (e->dirty || e->scroll_dirty) {
        if (e->windowless) {
            layout(e);
            e->scroll_dirty = false;
        } else {
            tt::UnwindUndo relayout_undo(nullptr, [](void *p) { __atomic_store_n(&static_cast<re *>(p)->in_relayout, false, __ATOMIC_RELEASE); }, /*at_end=*/true);
            {
                tt::NoStop ns;
                __atomic_store_n(&e->in_relayout, true, __ATOMIC_RELEASE);
                relayout_undo.held(e);
            }
            set_scroll_dirty(e, false);
            layout(e);
            /* a scroll bar that appeared or vanished changes the width: lay out again */
            int w = e->layout_width;
            update_scrollbars(e);
            RECT fr = format_rect(e);
            if (fr.right - fr.left != w) { e->dirty = true; layout(e); update_scrollbars(e); }
            set_scroll_dirty(e, false);
            {
                tt::NoStop ns;
                __atomic_store_n(&e->in_relayout, false, __ATOMIC_RELEASE);
                relayout_undo.end();
            }
        }
    }
    if (uint8_t pend = e->scroll_caret_pending) {
        e->scroll_caret_pending = 0;
        if (!e->windowless && (pend == 2 || e->focused)) {
            scroll_to(e, std::min(e->caret, len(e)));
            if (e->focused) caret_update(e);
        }
    }
}
COLORREF bk_color(re *e)
{
    if (!e->windowless && !enabled(e->hwnd)) return syscolor(COLOR_BTNFACE);
    return e->sys_bk ? syscolor(COLOR_WINDOW) : e->bk;
}
void paint(re *e, HDC dc)
{
    ensure_layout(e);
    gdi g(dc);
    RECT c;
    if (e->windowless) c = e->user_rect;
    else client_rect(e->hwnd, &c);
    g.fill_color(c, bk_color(e));
    RECT fr = format_rect(e);
    UI("gdi32", SaveDC, int (WINAPI *)(HDC));
    UI("gdi32", RestoreDC, BOOL (WINAPI *)(HDC, int));
    UI("gdi32", IntersectClipRect, int (WINAPI *)(HDC, int, int, int, int));
    UI("gdi32", ExtTextOutW, BOOL (WINAPI *)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const int *));
    int saved = SaveDC_(dc);
    struct ReDcRestore {
        HDC dc; int saved;
        static void cleanup(void *x)
        {
            auto *r = static_cast<ReDcRestore *>(x);
            if (!r) return;
            if (r->saved) { UI("gdi32", RestoreDC, BOOL (WINAPI *)(HDC, int)); RestoreDC_(r->dc, r->saved); }
            delete r;
        }
    };
    auto *dcr = saved ? new (std::nothrow) ReDcRestore{ dc, saved } : nullptr;
    tt::UnwindUndo dc_undo(dcr, ReDcRestore::cleanup);
    RECT clip = fr;
    clip.right += 1;
    if (!is_multiline(e)) { clip.top = c.top; clip.bottom = c.bottom; }
    IntersectClipRect_(dc, clip.left, clip.top, clip.right, clip.bottom);
    int lo = sel_lo(e), hi = sel_hi(e);
    bool show_sel = lo != hi && !e->hidesel && (e->focused || (!e->windowless && (style_of(e->hwnd) & ES_NOHIDESEL)));
    bool dis = !e->windowless && !enabled(e->hwnd);
    COLORREF sel_bg = e->focused ? syscolor(COLOR_HIGHLIGHT) : syscolor(COLOR_BTNFACE);
    COLORREF sel_fg = e->focused ? syscolor(COLOR_HIGHLIGHTTEXT) : syscolor(COLOR_WINDOWTEXT);
    g.mode(1 /* TRANSPARENT */);
    doc &d = e->d;
    int n = d.size();
    int ox = fr.left - e->xscroll, oy = fr.top - e->yscroll;
    uint32_t gen = e->layout_gen;
    bool aborted = false;
    for (size_t li = 0; li < e->lines.size() && !e->dead && !aborted; li++) {
        line L = e->lines[li];
        n = d.size();
        if (oy + L.y + L.h <= fr.top - 1 && is_multiline(e)) continue;
        if (oy + L.y >= fr.bottom && is_multiline(e)) break;
        int base = oy + L.y + L.ascent;
        if (!L.label.empty()) {
            const font_info &fi = font_for(e, dc, L.label_cf);
            g.select(fi.font);
            const CF &lc = d.cfs[L.label_cf];
            g.fg(dis ? syscolor(COLOR_GRAYTEXT) : (lc.effects & CFE_AUTOCOLOR) ? syscolor(COLOR_WINDOWTEXT) : lc.color);
            g.out(ox + L.label_x, base - fi.ascent, L.label);
        }
        if (L.end >= n && show_sel && hi > n && lo <= n && li + 1 == e->lines.size() && (size_t)n < e->xs.size()) {
            RECT r = { ox + e->xs[(size_t)n], oy + L.y, ox + e->xs[(size_t)n] + 4, oy + L.y + L.h };
            g.fill_color(r, sel_bg);
        }
        for (int i = L.start; i < L.end && i < n && !e->dead;) {
            /* a run: one format, one selection state, no tabs or breaks */
            char16_t ch = d.text[(size_t)i];
            bool sel = show_sel && i >= lo && i < hi;
            if (ch == u'\r' || ch == u'\n' || ch == u'\t' || ch == 0x0B) {
                if (sel) {
                    int w = ch == u'\t' ? e->cw[(size_t)i] : 4;
                    RECT r = { ox + e->xs[(size_t)i], oy + L.y, ox + e->xs[(size_t)i] + w, oy + L.y + L.h };
                    g.fill_color(r, sel_bg);
                }
                i++;
                continue;
            }
            if (ch == 0xFFFC) {
                re_ole_draw(e, dc, i, ox + e->xs[(size_t)i], oy + L.y);
                if (e->dead || e->dirty || e->layout_gen != gen) { aborted = true; break; }
                i++;
                continue;
            }
            uint16_t f = d.cf[(size_t)i];
            int j = i + 1;
            while (j < L.end && j < n && d.cf[(size_t)j] == f && (show_sel && j >= lo && j < hi) == sel && d.text[(size_t)j] != u'\r' && d.text[(size_t)j] != u'\n' &&
                   d.text[(size_t)j] != u'\t' && d.text[(size_t)j] != 0x0B && d.text[(size_t)j] != 0xFFFC)
                j++;
            const CF &cf = d.cfs[f];
            if (!(cf.effects & CFE_HIDDEN)) {
                const font_info &fi = font_for(e, dc, f);
                g.select(fi.font);
                int x0 = ox + e->xs[(size_t)i];
                int x1 = ox + e->xs[(size_t)j - 1] + e->cw[(size_t)j - 1];
                if (sel) { RECT r = { x0, oy + L.y, x1, oy + L.y + L.h }; g.fill_color(r, sel_bg); }
                else if (!(cf.effects & CFE_AUTOBACKCOLOR)) { RECT r = { x0, oy + L.y, x1, oy + L.y + L.h }; g.fill_color(r, cf.back); }
                COLORREF fg = sel ? sel_fg : dis ? syscolor(COLOR_GRAYTEXT) : (cf.effects & CFE_LINK) ? syscolor(COLOR_HOTLIGHT_) :
                              (cf.effects & CFE_AUTOCOLOR) ? syscolor(COLOR_WINDOWTEXT) : cf.color;
                g.fg(fg);
                std::u16string s = d.text.substr((size_t)i, (size_t)(j - i));
                if (cf.effects & (CFE_ALLCAPS | CFE_SMALLCAPS)) for (auto &ch2 : s) ch2 = (char16_t)tt_upcase16_hot(ch2);
                /* explicit advances: the layout's widths (justified spaces included) */
                std::vector<int> adv((size_t)(j - i));
                for (int k = i; k < j; k++) adv[(size_t)(k - i)] = e->cw[(size_t)k];
                ExtTextOutW_(dc, x0, base - fi.ascent - fi.raise, 0, nullptr, (LPCWSTR)s.c_str(), (UINT)s.size(), adv.data());
            }
            i = j;
        }
    }
    /* the caret */
    if (!aborted && !e->dead && e->focused && lo == hi && !e->hidesel) {
        POINT p = pos_of(e, e->caret);
        const line &L = e->lines[(size_t)line_of(e, e->caret)];
        RECT r = { p.x, p.y, p.x + 1, p.y + L.h };
        g.fill_color(r, syscolor(COLOR_WINDOWTEXT));
    }
    dc_undo.end();
    if (dcr) ReDcRestore::cleanup(dcr);
    else if (saved) RestoreDC_(dc, saved);
}

/* ------------------------------------------------------------------ notifications */

[[gnu::noinline]] void notify_selchange(re *e)
{
    tt_undo_left();
    if (e->dead || !(e->event_mask & ENM_SELCHANGE) || e->in_notify) return;
    SELCHANGE_ sc = {};
    sc.chrg.cpMin = sel_lo(e); sc.chrg.cpMax = sel_hi(e);
    sc.seltyp = sc.chrg.cpMin == sc.chrg.cpMax ? 0 : sc.chrg.cpMax - sc.chrg.cpMin > 1 ? (1 | 4) : 1;
    {
        tt::UnwindUndo on_unwind(nullptr, [](void *p) { __atomic_store_n(&static_cast<re *>(p)->in_notify, false, __ATOMIC_RELEASE); }, /*at_end=*/true);   /* an exception or TerminateThread out of the parent's procedure */
        {
            tt::NoStop ns;
            __atomic_store_n(&e->in_notify, true, __ATOMIC_RELEASE);
            on_unwind.held(e);
        }
        send_notify(e, &sc, EN_SELCHANGE);
        {
            tt::NoStop ns;
            __atomic_store_n(&e->in_notify, false, __ATOMIC_RELEASE);
            on_unwind.end();
        }
    }
}
void notify_changed(re *e)
{
    if (e->dead) return;
    /* EN_UPDATE only while the control is visible; ENM_CHANGE is masked while the parent handles EN_CHANGE, so an
     * edit from the handler does not recurse (Windows) */
    if ((e->event_mask & ENM_UPDATE) && e->hwnd && (style_of(e->hwnd) & WS_VISIBLE_)) {
        notify_cmd(e, EN_UPDATE);
        if (e->dead) return;
    }
    if (e->event_mask & ENM_CHANGE) {
        /* (an exception out of the parent's procedure leaves it masked: recorded on Windows 11) */
        e->event_mask &= ~(DWORD)ENM_CHANGE;
        DWORD during = e->event_mask;
        notify_cmd(e, EN_CHANGE);
        if (e->dead) return;
        if (e->event_mask == during) e->event_mask |= ENM_CHANGE;   /* unless the parent set a new mask meanwhile */
    }
}
void request_resize(re *e)
{
    if (e->dead || !(e->event_mask & ENM_REQUESTRESIZE)) return;
    ensure_layout(e);
    REQRESIZE_ rr = {};
    RECT c; client_rect(e->hwnd, &c);
    RECT fr = format_rect(e);
    rr.rc = c;
    rr.rc.bottom = c.top + e->doc_h + (c.bottom - fr.bottom) + (fr.top - c.top);
    send_notify(e, &rr, EN_REQUESTRESIZE);
}
/* EN_MSGFILTER: true when the parent swallows the message (it may also change it) */
bool msg_filter(re *e, UINT *m, WPARAM *wp, LPARAM *lp)
{
    bool key = (*m >= 0x100 && *m <= 0x109);
    bool mouse = (*m >= 0x200 && *m <= 0x20E);
    if (!((key && (e->event_mask & ENM_KEYEVENTS)) || (mouse && (e->event_mask & ENM_MOUSEEVENTS)))) return false;
    MSGFILTER_ mf = {};
    mf.msg = *m; mf.wParam = *wp; mf.lParam = *lp;
    if (send_notify(e, &mf, EN_MSGFILTER) || e->dead) return true;
    *m = mf.msg; *wp = mf.wParam; *lp = mf.lParam;
    return false;
}

/* ------------------------------------------------------------------ editing */

void auto_detect(re *e, int from = 0, int to = -1);
void auto_detect_range(re *e, int lo, int hi)
{
    int n = e->d.size();
    if (!n) return;
    int ps, pe1, ps2, pe;
    e->d.para_of(std::min(lo, n), &ps, &pe1);
    e->d.para_of(std::min(hi, n), &ps2, &pe);
    auto_detect(e, ps, pe);
}
void set_sel_raw(re *e, int a, int c)
{
    int n = len(e);
    int lim = n + (e->version == 1 ? 2 : 1);
    e->anchor = std::max(0, std::min(a, lim));
    e->caret = std::max(0, std::min(c, lim));
    int p = std::min(e->caret, n);
    /* typed text continues the format before the caret (at a paragraph start: the one after it) */
    if (p > 0 && e->d.text[(size_t)p - 1] != u'\r') e->ins_cf = e->d.cfs[e->d.cf[(size_t)p - 1]];
    else e->ins_cf = e->d.char_cf(p);
    e->ins_cf.effects &= ~(DWORD)CFE_LINK; e->ins_cf.url = 0;
    if (p < n && (e->d.char_cf(p).effects & CFE_LINK) && p > 0 && (e->d.char_cf(p - 1).effects & CFE_LINK)) { e->ins_cf.effects |= CFE_LINK; e->ins_cf.url = e->d.char_cf(p - 1).url; }
}
void sel_changed(re *e, bool scroll)
{
    e->typing = false;
    if (e->windowless) return;
    if (scroll) {
        if (e->dirty || e->scroll_dirty || !e->redraw) e->scroll_caret_pending = 2;
        else scroll_to(e, e->caret);
    }
    if (!e->dirty && !e->scroll_dirty && !e->scroll_caret_pending) caret_update(e);
    if (e->redraw) invalidate(e->hwnd);
    notify_selchange(e);
}
void set_sel(re *e, int a, int c, bool scroll = true)
{
    int oa = e->anchor, oc = e->caret;
    CF keep = e->ins_cf;
    set_sel_raw(e, a, c);
    if (oa == e->anchor && oc == e->caret) e->ins_cf = keep;   /* Windows: setting the same selection again keeps the insertion format */
    if (oa != e->anchor || oc != e->caret || scroll) sel_changed(e, scroll);
}
static void ole_pos_rebuild(re *e)
{
    e->ole_pos.clear();
    if (e->ole_objs.empty()) return;
    (void)tt::try_vec_grow(e->ole_pos, e->ole_objs.size());
    for (size_t i = 0; i < e->d.text.size(); i++)
        if (e->d.text[i] == 0xFFFC) e->ole_pos.push_back((int)i);
}
static size_t ole_lower_bound(const re *e, int cp)
{
    return (size_t)(std::lower_bound(e->ole_pos.begin(), e->ole_pos.end(), cp) - e->ole_pos.begin());
}
static void ole_slice_copy(const re *e, int lo, int hi, std::vector<re_ole_entry *> &out)
{
    if (e->ole_objs.empty() || lo >= hi) return;
    size_t before = ole_lower_bound(e, lo);
    size_t end = std::min(ole_lower_bound(e, hi), e->ole_objs.size());
    for (size_t i = before; i < end; i++) {
        re_ole_entry *en = e->ole_objs[i];
        re_ole_entry_addref(en);
        out.push_back(en);
    }
}
void push_undo_range(re *e, int lo, int hi, int ins_len, bool typing, std::vector<re_ole_item> *dead_out = nullptr)
{
    if (e->undo_suspended) return;
    int n = e->d.size();
    lo = std::clamp(lo, 0, n);
    hi = std::clamp(hi, lo, n);
    if (ins_len < 0) ins_len = 0;
    std::vector<re_ole_item> local_dead;
    auto &dead = dead_out ? *dead_out : local_dead;
    if (e->undo_disabled || !e->undo_limit) {
        e->typing = typing;
        re_ole_detach_snaps(e->undo, dead);
        re_ole_detach_snaps(e->redo, dead);
        if (!dead_out) re_ole_release_items(local_dead);
        return;
    }
    if (typing && e->typing && !e->undo.empty() && e->undo.back().kind == UNDO_RANGE) {
        undo_rec &r = e->undo.back();
        if (lo < r.pos) {
            r.old_text.insert(0, e->d.text, (size_t)lo, (size_t)(r.pos - lo));
            r.old_cf.insert(r.old_cf.begin(), e->d.cf.begin() + lo, e->d.cf.begin() + r.pos);
            r.old_pf.insert(r.old_pf.begin(), e->d.pf.begin() + lo, e->d.pf.begin() + r.pos);
            std::vector<re_ole_entry *> pre_ole;
            ole_slice_copy(e, lo, r.pos, pre_ole);
            if (!pre_ole.empty()) r.ole_objs.insert(r.ole_objs.begin(), pre_ole.begin(), pre_ole.end());
            r.new_len += (r.pos - lo);
            r.pos = lo;
        }
        int r_end = r.pos + r.new_len;
        if (hi > r_end) {
            r.old_text.append(e->d.text, (size_t)r_end, (size_t)(hi - r_end));
            r.old_cf.insert(r.old_cf.end(), e->d.cf.begin() + r_end, e->d.cf.begin() + hi);
            r.old_pf.insert(r.old_pf.end(), e->d.pf.begin() + r_end, e->d.pf.begin() + hi);
            ole_slice_copy(e, r_end, hi, r.ole_objs);
            r.new_len = hi - r.pos;
        }
        r.new_len = r.new_len - (hi - lo) + ins_len;
        re_ole_detach_snaps(e->redo, dead);
        if (!dead_out) re_ole_release_items(local_dead);
        return;
    }
    e->typing = typing;
    undo_rec rec;
    rec.kind = UNDO_RANGE;
    rec.pos = lo;
    rec.new_len = ins_len;
    rec.old_text = e->d.text.substr((size_t)lo, (size_t)(hi - lo));
    rec.old_cf.assign(e->d.cf.begin() + lo, e->d.cf.begin() + hi);
    rec.old_pf.assign(e->d.pf.begin() + lo, e->d.pf.begin() + hi);
    rec.old_end_cf = e->d.end_cf;
    rec.old_end_pf = e->d.end_pf;
    rec.anchor = e->anchor;
    rec.caret = e->caret;
    ole_slice_copy(e, lo, hi, rec.ole_objs);
    if (tt::try_deque_push_ok(e->undo)) {
        e->undo.push_back(std::move(rec));
        while ((int)e->undo.size() > e->undo_limit) {
            re_ole_detach_vec(e->undo.front().ole_objs, dead);
            e->undo.pop_front();
        }
    } else {
        re_ole_detach_vec(rec.ole_objs, dead);
    }
    re_ole_detach_snaps(e->redo, dead);
    if (!dead_out) re_ole_release_items(local_dead);
}
void push_undo_full_move(re *e, std::vector<re_ole_item> *dead_out)
{
    if (e->undo_suspended) {
        /* set_document replaces d.cfs/d.pfs: drop prior UNDO_RANGE records whose format indices would dangle */
        re_ole_detach_vec(e->ole_objs, *dead_out);
        e->ole_pos.clear();
        re_ole_detach_snaps(e->undo, *dead_out);
        re_ole_detach_snaps(e->redo, *dead_out);
        return;
    }
    e->typing = false;
    if (e->undo_disabled || !e->undo_limit) {
        re_ole_detach_vec(e->ole_objs, *dead_out);
        e->ole_pos.clear();
        re_ole_detach_snaps(e->undo, *dead_out);
        re_ole_detach_snaps(e->redo, *dead_out);
        return;
    }
    undo_rec rec;
    rec.kind = UNDO_FULL;
    rec.full_doc = std::move(e->d);
    rec.anchor = e->anchor;
    rec.caret = e->caret;
    rec.ole_objs = std::move(e->ole_objs);
    e->ole_pos.clear();
    if (tt::try_deque_push_ok(e->undo)) {
        e->undo.push_back(std::move(rec));
        while ((int)e->undo.size() > e->undo_limit) {
            re_ole_detach_vec(e->undo.front().ole_objs, *dead_out);
            e->undo.pop_front();
        }
    } else {
        re_ole_detach_vec(rec.ole_objs, *dead_out);
    }
    re_ole_detach_snaps(e->redo, *dead_out);
}
/* after an edit: defer layout to WM_PAINT / metric / scroll / caret queries so bulk appends are O(N).
 * Format indices only ever get added, so the font cache stays valid unless the whole document was replaced. */
void doc_changed(re *e, bool notify = true)
{
    if (e->fonts.size() > e->d.cfs.size()) free_fonts(e);
    e->dirty = true;
    if (e->windowless) return;
    set_scroll_dirty(e, true);
    if (e->redraw) invalidate(e->hwnd);
    if (notify) { notify_changed(e); if (e->dead) return; request_resize(e); }
}
/* replace [lo, hi) by `ins` (a document fragment); the final mark (hi = length + 1) stays */
void replace_range(re *e, int lo, int hi, const doc &ins, std::vector<re_ole_item> *dead_out = nullptr)
{
    doc &d = e->d;
    int n = d.size();
    if (hi > n) hi = n;
    if (lo > hi) lo = hi;
    std::vector<re_ole_item> local_dead;
    auto &dead = dead_out ? *dead_out : local_dead;
    /* keep ole_objs and sorted ole_pos aligned 1-to-1 with 0xFFFC characters in d.text (O(log K)) */
    std::vector<int> ins_obj_pos;
    for (size_t i = 0; i < ins.text.size(); i++)
        if (ins.text[i] == 0xFFFC) ins_obj_pos.push_back(lo + (int)i);
    if (!e->ole_objs.empty() || !ins_obj_pos.empty()) {
        size_t obj_before = ole_lower_bound(e, lo);
        size_t end_del = std::min(ole_lower_bound(e, hi), e->ole_objs.size());
        if (obj_before < end_del) {
            for (size_t i = obj_before; i < end_del; i++) re_ole_entry_drop(e->ole_objs[i], dead);
            e->ole_objs.erase(e->ole_objs.begin() + (ptrdiff_t)obj_before, e->ole_objs.begin() + (ptrdiff_t)end_del);
            e->ole_pos.erase(e->ole_pos.begin() + (ptrdiff_t)obj_before, e->ole_pos.begin() + (ptrdiff_t)end_del);
        }
        int delta = (int)ins.text.size() - (hi - lo);
        if (delta != 0) {
            for (size_t i = obj_before; i < e->ole_pos.size(); i++) e->ole_pos[i] += delta;
        }
        if (!ins_obj_pos.empty()) {
            size_t pos = std::min(obj_before, e->ole_objs.size());
            e->ole_objs.insert(e->ole_objs.begin() + (ptrdiff_t)pos, ins_obj_pos.size(), nullptr);
            e->ole_pos.insert(e->ole_pos.begin() + (ptrdiff_t)pos, ins_obj_pos.begin(), ins_obj_pos.end());
        }
    }
    std::vector<uint16_t> cmap(ins.cfs.size()), pmap(ins.pfs.size());
    for (size_t i = 0; i < ins.cfs.size(); i++) cmap[i] = d.cf_index(ins.cfs[i]);
    for (size_t i = 0; i < ins.pfs.size(); i++) pmap[i] = d.pf_index(ins.pfs[i]);
    size_t del_n = (size_t)(hi - lo), ins_n = ins.text.size();
    d.text.replace((size_t)lo, del_n, ins.text);
    auto replace_fmt = [&](std::vector<uint16_t> &dst, const std::vector<uint16_t> &src, const std::vector<uint16_t> &map) {
        if (ins_n > del_n) {
            size_t grow = ins_n - del_n;
            (void)tt::try_vec_grow(dst, dst.size() + grow);
            dst.insert(dst.begin() + hi, grow, 0);
        } else if (del_n > ins_n) {
            dst.erase(dst.begin() + lo + (ptrdiff_t)ins_n, dst.begin() + hi);
        }
        for (size_t i = 0; i < ins_n; i++) dst[(size_t)lo + i] = map[src[i]];
    };
    replace_fmt(d.cf, ins.cf, cmap);
    replace_fmt(d.pf, ins.pf, pmap);
    tom_on_replace(e, lo, hi, (int)ins.text.size());
    e->dirty = true;
    e->layout_gen++;
    /* inserted paragraph marks without a format of their own take the paragraph's */
    if (!dead_out) re_ole_release_items(local_dead);
}
doc plain_doc(const std::u16string &s, const CF &cf, uint16_t pfi_src, const doc &src)
{
    doc o;
    uint16_t c = o.cf_index(cf);
    uint16_t p = o.pf_index(src.pfs[pfi_src]);
    for (char16_t ch : s) o.push(ch, c, p);
    return o;
}
/* the paragraph format index in effect at position p */
WINAPI uint16_t pf_at(re *e, int p)
{
    int ps, pe;
    e->d.para_of(p, &ps, &pe);
    return pe < len(e) ? e->d.pf[(size_t)pe] : e->d.end_pf;
}
/* insert plain text over the selection; false when the limit leaves no room */
bool insert_text(re *e, std::u16string s, bool undoable, bool typing, bool check_limit)
{
    s = normalize(s, !is_multiline(e), e->version == 1);
    int lo = std::min(sel_lo(e), len(e)), hi = std::min(sel_hi(e), len(e));
    if (check_limit && e->limit >= 0) {
        long room = e->limit - (len(e) - (hi - lo));
        if (room < 0) room = 0;
        if ((long)s.size() > room) {
            notify_cmd(e, EN_MAXTEXT);
            if (e->dead) return false;
            /* the parent may have changed the text or the selection */
            lo = std::min(sel_lo(e), len(e)); hi = std::min(sel_hi(e), len(e));
            room = e->limit < 0 ? (long)s.size() : std::max(0L, e->limit - (len(e) - (hi - lo)));
            if ((long)s.size() > room) s.resize((size_t)room);
            if (s.empty() && lo == hi) return false;
        }
    }
    DeadOleGuard dead;
    if (undoable) {
        int ulo = lo, uhi = hi, uins = (int)s.size();
        if (e->auto_url && len(e) > 0) {
            int ps, pe1, ps2, pe;
            e->d.para_of(lo, &ps, &pe1);
            e->d.para_of(hi, &ps2, &pe);
            ulo = ps; uhi = pe; uins = (pe - ps) - (hi - lo) + (int)s.size();
        }
        push_undo_range(e, ulo, uhi, uins, typing, &dead.vec());
    } else if (!typing) e->typing = false;
    doc ins = plain_doc(s, e->ins_cf, pf_at(e, lo), e->d);
    replace_range(e, lo, hi, ins, &dead.vec());
    CF keep = e->ins_cf;
    int np = lo + (int)s.size();
    e->anchor = e->caret = np;
    e->ins_cf = keep;
    if (lo != hi || !s.empty()) e->modified = true;
    if (e->auto_url) auto_detect_range(e, lo, np);
    doc_changed(e);
    if (e->dead) { dead.flush(); return true; }
    if (!typing) e->typing = false;
    if (!e->windowless && e->scroll_caret_pending < 1) e->scroll_caret_pending = 1;
    notify_selchange(e);
    dead.flush();
    return true;
}
void delete_sel(re *e, bool undoable, bool typing = false)
{
    int lo = std::min(sel_lo(e), len(e)), hi = std::min(sel_hi(e), len(e));
    if (lo == hi) return;
    DeadOleGuard dead;
    if (undoable) {
        int ulo = lo, uhi = hi, uins = 0;
        if (e->auto_url && len(e) > 0) {
            int ps, pe1, ps2, pe;
            e->d.para_of(lo, &ps, &pe1);
            e->d.para_of(hi, &ps2, &pe);
            ulo = ps; uhi = pe; uins = (pe - ps) - (hi - lo);
        }
        push_undo_range(e, ulo, uhi, uins, typing, &dead.vec());
    }
    replace_range(e, lo, hi, doc(), &dead.vec());
    if (len(e) == 0) e->d.end_pf = e->d.pf_index(e->def_pf);
    set_sel_raw(e, lo, lo);
    e->modified = true;
    if (e->auto_url) auto_detect_range(e, lo, lo);
    doc_changed(e);
    if (e->dead) { dead.flush(); return; }
    if (!e->windowless && e->scroll_caret_pending < 1) e->scroll_caret_pending = 1;
    notify_selchange(e);
    dead.flush();
}

/* EM_AUTOURLDETECT: CFE_LINK on the URL-like words, off elsewhere (links the application set
 * stay) */
bool url_neutral(char16_t c) { static const char16_t n[] = u"!\"'(),-.:;<>?[]{}"; for (const char16_t *p = n; *p; p++) if (*p == c) return true; return false; }
bool url_prefix(const std::u16string &s)
{
    static const char16_t *const pre[] = { u"prospero:", u"telnet:", u"gopher:", u"mailto:", u"https:", u"file:", u"news:", u"wais:", u"nntp:", u"http:", u"www.", u"ftp:" };
    for (const char16_t *p : pre) {
        size_t k = 0; while (p[k]) k++;
        if (s.size() >= k && s.compare(0, k, p) == 0) {
            if (k == 4 && s.size() == 4) return false;   /* "www." alone */
            return true;
        }
    }
    return false;
}
void auto_detect(re *e, int from, int to)
{
    doc &d = e->d;
    int n = d.size();
    if (to < 0 || to > n) to = n;
    if (from < 0) from = 0;
    if (from >= to) return;
    std::vector<bool> link((size_t)(to - from), false);
    int i = from;
    while (i < to) {
        bool quoted = false;
        while (i < to && ((tt_ctype1(d.text[(size_t)i]) & 8 /* C1_SPACE */) || url_neutral(d.text[(size_t)i]))) { quoted = d.text[(size_t)i] == u'<'; i++; }
        if (i >= to) break;
        int s = i, neutral_end = -1, space_end = -1;
        for (; i < to; i++) {
            char16_t c = d.text[(size_t)i];
            if ((tt_ctype1(c) & 8 /* C1_SPACE */) || c == 0x0B) {
                if (quoted && c != u'\r') { if (space_end < 0) space_end = neutral_end >= 0 ? neutral_end : i; }
                else break;
            } else if (url_neutral(c)) {
                if (quoted && c == u'>') { neutral_end = space_end = -1; break; }
                if (neutral_end < 0) neutral_end = i;
            } else neutral_end = -1;
        }
        int end = space_end >= 0 ? space_end : neutral_end >= 0 ? neutral_end : i;
        if (url_prefix(d.text.substr((size_t)s, (size_t)(end - s)))) for (int k = s; k < end; k++) link[(size_t)(k - from)] = true;
        i = end;
    }
    for (int k = from; k < to; k++) {
        CF c = d.cfs[d.cf[(size_t)k]];
        bool has = (c.effects & CFE_LINK) != 0;
        if (has && c.url) continue;          /* a HYPERLINK field */
        if (has == link[(size_t)(k - from)]) continue;
        if (link[(size_t)(k - from)]) c.effects |= CFE_LINK; else c.effects &= ~(DWORD)CFE_LINK;
        d.cf[(size_t)k] = d.cf_index(c);
    }
}

/* the whole document from a fragment (WM_SETTEXT, EM_SETTEXTEX without ST_SELECTION, stream-in) */
void set_document(re *e, doc nd, bool keep_undo)
{
    /* Preserve scrollbar state transitions (e.g. WM_SETTEXT(long) -> WM_SETTEXT(0, 0) hiding WS_VSCROLL) */
    if (!e->windowless && e->redraw && e->dirty && e->want_vscroll && !e->vscroll_shown && e->d.size() > 0)
        ensure_layout(e);
    DeadOleGuard dead;
    if (!is_multiline(e)) {
        size_t cut = nd.text.find(u'\r');
        if (cut != std::u16string::npos) { nd.text.resize(cut); nd.cf.resize(cut); nd.pf.resize(cut); }
    }
    if (keep_undo) {
        push_undo_full_move(e, &dead.vec());
    } else {
        re_ole_detach_snaps(e->undo, dead.vec());
        re_ole_detach_snaps(e->redo, dead.vec());
        re_ole_detach_vec(e->ole_objs, dead.vec());
        e->ole_pos.clear();
    }
    e->typing = false;
    for (size_t i = 0; i < nd.text.size(); i++) {
        if (nd.text[i] == 0xFFFC) {
            e->ole_objs.push_back(nullptr);
            e->ole_pos.push_back((int)i);
        }
    }
    e->d = std::move(nd);
    e->layout_gen++;
    free_fonts(e);
    if (e->limit >= 0 && len(e) > e->limit) e->limit = len(e);
    bool moved = e->anchor || e->caret;
    e->anchor = e->caret = 0;
    set_sel_raw(e, 0, 0);
    e->yscroll = e->xscroll = 0;
    e->scroll_caret_pending = 0;
    e->zoom_num = e->zoom_den = 0;
    if (e->auto_url) auto_detect(e);
    doc_changed(e);
    if (e->dead) { dead.flush(); return; }
    if (!e->dirty) caret_update(e);
    if (moved) notify_selchange(e);   /* the selection went back to 0 (Windows: EN_SELCHANGE) */
    dead.flush();
}
doc text_doc(re *e, const std::u16string &s)
{
    doc o;
    uint16_t c = o.cf_index(e->def_cf);
    uint16_t p = o.pf_index(e->def_pf);
    std::u16string t = normalize(s, !is_multiline(e), e->version == 1);
    for (char16_t ch : t) o.push(ch, c, p);
    o.end_cf = c; o.end_pf = p;
    return o;
}
/* read RTF; selection: into the selection (the final \par kept); the characters inserted, -1 on error */
static void expand_doc_crlf_v1(doc &nd)
{
    std::u16string nt;
    std::vector<uint16_t> nc, np;
    nt.reserve(nd.text.size() + 16);
    nc.reserve(nd.cf.size() + 16);
    np.reserve(nd.pf.size() + 16);
    for (size_t i = 0; i < nd.text.size(); i++) {
        char16_t ch = nd.text[i];
        nt.push_back(ch); nc.push_back(nd.cf[i]); np.push_back(nd.pf[i]);
        if (ch == u'\r') { nt.push_back(u'\n'); nc.push_back(nd.cf[i]); np.push_back(nd.pf[i]); }
    }
    nd.text = std::move(nt); nd.cf = std::move(nc); nd.pf = std::move(np);
}
int load_rtf(re *e, const char *data, size_t n, bool selection, bool keep_undo, DWORD *rtf_err = nullptr, bool allow_bare_brace = false)
{
    doc nd;
    if (selection) {
        int lo = std::min(sel_lo(e), len(e));
        CF base = e->ins_cf;
        PF bpf = e->d.pfs[pf_at(e, lo)];
        if (!rtf_read(data, n, base, bpf, false, &nd, rtf_err, allow_bare_brace)) return -1;
        if (e->version == 1) expand_doc_crlf_v1(nd);
        DeadOleGuard dead;
        int hi = std::min(sel_hi(e), len(e));
        int cut_hi = hi;
        if (!is_multiline(e)) {
            size_t cut = nd.text.find(u'\r');
            if (cut != std::u16string::npos) { nd.text.resize(cut); nd.cf.resize(cut); nd.pf.resize(cut); cut_hi = len(e); }
        }
        int ulo = lo, uhi = cut_hi, uins = nd.size();
        if (e->auto_url && len(e) > 0) {
            int ps, pe1, ps2, pe;
            e->d.para_of(lo, &ps, &pe1);
            e->d.para_of(cut_hi, &ps2, &pe);
            ulo = ps; uhi = pe; uins = (pe - ps) - (cut_hi - lo) + nd.size();
        }
        push_undo_range(e, ulo, uhi, uins, false, &dead.vec());
        replace_range(e, lo, cut_hi, nd, &dead.vec());
        int np = std::min(lo + nd.size(), len(e));
        set_sel_raw(e, np, np);
        e->modified = true;
        if (e->auto_url) auto_detect_range(e, lo, np);
        if (!e->windowless && e->scroll_caret_pending < 1) e->scroll_caret_pending = 1;
        doc_changed(e);
        dead.flush();
        return nd.size();
    }
    if (!rtf_read(data, n, e->def_cf, e->def_pf, true, &nd, rtf_err, allow_bare_brace)) return -1;
    if (e->version == 1) expand_doc_crlf_v1(nd);
    int count = nd.size();
    set_document(e, nd, keep_undo);
    return count;
}

/* ------------------------------------------------------------------ formats */

bool cf_size_ok(UINT cb) { return cb == sizeof(CHARFORMATA_) || cb == sizeof(CHARFORMATW_) || cb == sizeof(CHARFORMAT2A_) || cb == sizeof(CHARFORMAT2W_); }
bool cf_is_w(UINT cb) { return cb == sizeof(CHARFORMATW_) || cb == sizeof(CHARFORMAT2W_); }
bool cf_is_2(UINT cb) { return cb == sizeof(CHARFORMAT2A_) || cb == sizeof(CHARFORMAT2W_); }
/* the CHARFORMAT2 fields from wWeight on (offset 92 in the W layout, 60 in the A one) */
#pragma pack(push, 4)
struct CF2_TAIL { WORD wWeight; SHORT sSpacing; COLORREF crBackColor; DWORD lcid, dwReserved; SHORT sStyle; WORD wKerning; BYTE bUnderlineType, bAnimation, bRevAuthor, bUnderlineColor; };
#pragma pack(pop)
static_assert(offsetof(CHARFORMAT2W_, crBackColor) - offsetof(CHARFORMAT2W_, wWeight) == offsetof(CF2_TAIL, crBackColor) &&
              offsetof(CHARFORMAT2A_, crBackColor) - offsetof(CHARFORMAT2A_, wWeight) == offsetof(CF2_TAIL, crBackColor) &&
              offsetof(CHARFORMAT2W_, bUnderlineType) - offsetof(CHARFORMAT2W_, wWeight) == offsetof(CF2_TAIL, bUnderlineType), "CHARFORMAT2 tail");
CF2_TAIL *cf_tail(void *p, UINT cb) { return cb == sizeof(CHARFORMAT2W_) ? (CF2_TAIL *)&((CHARFORMAT2W_ *)p)->wWeight : cb == sizeof(CHARFORMAT2A_) ? (CF2_TAIL *)&((CHARFORMAT2A_ *)p)->wWeight : nullptr; }

/* apply the masked fields of a CHARFORMAT(2) to a format */
void cf_apply(CF &c, const void *p)
{
    const CHARFORMAT_HEAD *h = (const CHARFORMAT_HEAD *)p;
    UINT cb = h->cbSize;
    DWORD m = h->dwMask;
    if (!cf_is_2(cb)) m &= CFM_ALL;
    static const DWORD effect_masks = CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | CFM_STRIKEOUT | CFM_PROTECTED | CFM_LINK | CFM_SMALLCAPS | CFM_ALLCAPS |
                                      CFM_HIDDEN | CFM_OUTLINE | CFM_SHADOW | CFM_EMBOSS | CFM_IMPRINT | CFM_DISABLED | CFM_REVISED | CFM_SUBSCRIPT;
    DWORD em = m & effect_masks;
    c.effects = (c.effects & ~em) | (h->dwEffects & em);
    if ((m & CFM_SUBSCRIPT) && (h->dwEffects & CFE_SUBSCRIPT) && (h->dwEffects & CFE_SUPERSCRIPT)) c.effects &= ~(DWORD)CFE_SUPERSCRIPT;
    if (m & CFM_BOLD) c.weight = (h->dwEffects & CFE_BOLD) ? 700 : 400;
    if (m & CFM_COLOR) { c.effects = (c.effects & ~(DWORD)CFE_AUTOCOLOR) | (h->dwEffects & CFE_AUTOCOLOR); c.color = h->crTextColor; }
    if (m & CFM_SIZE) { if (h->yHeight > 0) c.height = h->yHeight > 0xFFFFFF ? 0xFFFFFF : h->yHeight; }
    if (m & CFM_OFFSET) c.offset = h->yOffset;
    if (m & CFM_CHARSET) c.charset = h->bCharSet;
    if (m & CFM_FACE) {
        std::u16string f;
        if (cf_is_w(cb)) { const WCHAR *w = ((const CHARFORMATW_ *)p)->face; for (int i = 0; i < 32 && w[i]; i++) f.push_back((char16_t)w[i]); }
        else { const char *a = ((const CHARFORMATA_ *)p)->face; size_t k = strnlen(a, 32); f = cp_decode(0, a, k); }
        c.face = intern(f);
        c.pitch = h->bPitchAndFamily;
    }
    if ((m & CFM_LINK) && !(h->dwEffects & CFE_LINK)) c.url = 0;
    if (const CF2_TAIL *t = cf_tail((void *)p, cb)) {
        if (m & CFM_WEIGHT) { c.weight = t->wWeight; if (t->wWeight >= 550) c.effects |= CFE_BOLD; else c.effects &= ~(DWORD)CFE_BOLD; }
        if (m & 0x00200000 /* CFM_SPACING */) c.spacing = t->sSpacing;
        if (m & 0x00100000 /* CFM_KERNING */) c.kerning = t->wKerning;
        if (m & CFM_BACKCOLOR) { c.effects = (c.effects & ~(DWORD)CFE_AUTOBACKCOLOR) | (h->dwEffects & CFE_AUTOBACKCOLOR); c.back = t->crBackColor; }
        if (m & CFM_LCID) c.lcid = t->lcid;
        if (m & CFM_UNDERLINETYPE) {
            c.ultype = t->bUnderlineType;
            if (t->bUnderlineType == 0) c.effects &= ~(DWORD)CFE_UNDERLINE; else if (!(m & CFM_UNDERLINE)) c.effects |= CFE_UNDERLINE;
        }
    }
}
/* a format into a CHARFORMAT(2); mask: what to report */
void cf_fill(const CF &c, void *p, DWORD mask)
{
    CHARFORMAT_HEAD *h = (CHARFORMAT_HEAD *)p;
    UINT cb = h->cbSize;
    h->dwMask = mask & (cf_is_2(cb) ? CFM_ALL2 : CFM_ALL);
    h->dwEffects = c.effects & (cf_is_2(cb) ? (DWORD)CFE_MASK2 : (DWORD)(CFM_EFFECTS & ~CFM_COLOR) | CFE_AUTOCOLOR);
    if (c.weight >= 600 || (c.effects & CFE_BOLD)) h->dwEffects |= CFE_BOLD;
    h->yHeight = c.height; h->yOffset = c.offset; h->crTextColor = c.color; h->bCharSet = c.charset; h->bPitchAndFamily = c.pitch;
    std::u16string f = interned(c.face);
    if (cf_is_w(cb)) { WCHAR *w = ((CHARFORMATW_ *)p)->face; memset(w, 0, 64); for (size_t i = 0; i < 31 && i < f.size(); i++) w[i] = f[i]; }
    else { char *a = ((CHARFORMATA_ *)p)->face; memset(a, 0, 32); std::string s = cp_encode(0, f); memcpy(a, s.data(), std::min<size_t>(31, s.size())); }
    if (CF2_TAIL *t = cf_tail(p, cb)) {
        t->wWeight = (WORD)(c.weight ? c.weight : 400);
        if ((c.effects & CFE_BOLD) && t->wWeight < 700) t->wWeight = 700;
        t->sSpacing = c.spacing; t->crBackColor = c.back; t->lcid = c.lcid; t->dwReserved = 0; t->sStyle = 0; t->wKerning = c.kerning;
        /* the type is kept apart from CFE_UNDERLINE: clearing the effect leaves CFU_UNDERLINEDOUBLE etc. */
        t->bUnderlineType = (c.effects & CFE_UNDERLINE) && !c.ultype ? 1 : c.ultype;
        t->bAnimation = 0; t->bRevAuthor = 0; t->bUnderlineColor = 0;
    }
}
/* the mask bits on which two formats differ */
DWORD cf_diff(const CF &a, const CF &b)
{
    DWORD m = 0;
    DWORD ed = a.effects ^ b.effects;
    m |= ed & (CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | CFM_STRIKEOUT | CFM_PROTECTED | CFM_LINK | CFM_SMALLCAPS | CFM_ALLCAPS | CFM_HIDDEN | CFM_OUTLINE |
               CFM_SHADOW | CFM_EMBOSS | CFM_IMPRINT | CFM_DISABLED | CFM_REVISED);
    if (ed & (CFE_SUBSCRIPT | CFE_SUPERSCRIPT)) m |= CFM_SUBSCRIPT;
    if ((ed & CFE_AUTOCOLOR) || (!(a.effects & CFE_AUTOCOLOR) && a.color != b.color)) m |= CFM_COLOR;
    if ((ed & CFE_AUTOBACKCOLOR) || (!(a.effects & CFE_AUTOBACKCOLOR) && a.back != b.back)) m |= CFM_BACKCOLOR;
    if (a.height != b.height) m |= CFM_SIZE;
    if (a.offset != b.offset) m |= CFM_OFFSET;
    if (a.charset != b.charset) m |= CFM_CHARSET;
    if (a.face != b.face) m |= CFM_FACE;
    if (a.weight != b.weight) m |= CFM_WEIGHT;
    if (a.spacing != b.spacing) m |= 0x00200000 /* CFM_SPACING */;
    if (a.kerning != b.kerning) m |= 0x00100000 /* CFM_KERNING */;
    if (a.lcid != b.lcid) m |= CFM_LCID;
    if (a.ultype != b.ultype) m |= CFM_UNDERLINETYPE;
    return m;
}
LRESULT get_char_format(re *e, WPARAM flags, void *p)
{
    uint32_t cb = 0;
    if (!p || !tt_peek_u32(p, &cb) || !cf_size_ok(cb) || !tt_mem_writable(p, cb)) return 0;
    alignas(8) uint8_t out_buf[sizeof(CHARFORMAT2W_)] = {};
    ((CHARFORMAT_HEAD *)out_buf)->cbSize = cb;
    DWORD full = cf_is_2(cb) ? CFM_ALL2 : CFM_ALL;
    if (!(flags & SCF_SELECTION)) { cf_fill(e->def_cf, out_buf, full); return tt_probe_poke_copy(p, out_buf, cb) ? ((const CHARFORMAT_HEAD *)out_buf)->dwMask : 0; }
    int raw_lo = sel_lo(e), raw_hi = sel_hi(e), n = len(e);
    if (raw_lo == raw_hi) { cf_fill(e->ins_cf, out_buf, full); return tt_probe_poke_copy(p, out_buf, cb) ? ((const CHARFORMAT_HEAD *)out_buf)->dwMask : 0; }
    if (raw_lo >= n) { cf_fill(e->d.char_cf(n), out_buf, full); return tt_probe_poke_copy(p, out_buf, cb) ? ((const CHARFORMAT_HEAD *)out_buf)->dwMask : 0; }
    int lo = raw_lo, hi = std::min(raw_hi, n);
    CF agg = e->d.char_cf(lo);
    DWORD mask = full;
    for (int i = lo + 1; i < hi; i++) {
        if (e->d.cf[(size_t)i] != e->d.cf[(size_t)lo]) {
            const CF &cur = e->d.char_cf(i);
            mask &= ~cf_diff(e->d.char_cf(lo), cur);
            agg.effects |= cur.effects;
        }
    }
    cf_fill(agg, out_buf, mask);
    return tt_probe_poke_copy(p, out_buf, cb) ? ((const CHARFORMAT_HEAD *)out_buf)->dwMask : 0;
}
bool is_word_char(char16_t c) { return c == u'_' || (tt_ctype1(c) & 0x104) /* C1_ALPHA | C1_DIGIT */; }
int word_start(re *e, int p) { while (p > 0 && is_word_char(e->d.text[(size_t)p - 1])) p--; return p; }
int word_end(re *e, int p) { int n = len(e); while (p < n && is_word_char(e->d.text[(size_t)p])) p++; return p; }
LRESULT set_char_format(re *e, WPARAM flags, const void *p)
{
    uint32_t cb = 0;
    if (!p || !tt_peek_u32(p, &cb) || !cf_size_ok(cb) || !tt_mem_readable(p, cb)) return 0;
    /* plain text has one format: only SCF_ALL and SCF_DEFAULT apply */
    if ((e->text_mode & TM_PLAINTEXT) && (flags & (SCF_SELECTION | SCF_WORD)) && !(flags & SCF_ALL)) return 0;
    alignas(8) uint8_t snap[sizeof(CHARFORMAT2W_)] = {};
    if (!tt_probe_peek_copy(snap, p, cb)) return 0;
    ((CHARFORMAT_HEAD *)snap)->cbSize = cb;
    doc &d = e->d;
    int n = d.size();
    DeadOleGuard dead;
    auto apply_range = [&](int lo, int hi) {
        for (int i = lo; i < hi && i < n; i++) { CF c = d.cfs[d.cf[(size_t)i]]; cf_apply(c, snap); d.cf[(size_t)i] = d.cf_index(c); }
    };
    if (flags & SCF_ALL) {
        /* undoable and a modification even on an empty control (Windows) */
        if (!e->in_notify) push_undo_range(e, 0, n, n, false, &dead.vec());
        e->modified = true;
        apply_range(0, n);
        CF c = d.cfs[d.end_cf]; cf_apply(c, snap); d.end_cf = d.cf_index(c);
        cf_apply(e->ins_cf, snap);
        cf_apply(e->def_cf, snap);
    } else if (flags & (SCF_SELECTION | SCF_WORD)) {
        int lo = sel_lo(e), hi = sel_hi(e);
        if ((flags & SCF_WORD) && lo == hi) { lo = word_start(e, lo); hi = word_end(e, hi); }
        if (lo == hi) {
            if ((flags & SCF_WORD) && !e->in_notify) push_undo_range(e, lo, lo, 0, false, &dead.vec());
            cf_apply(e->ins_cf, snap);
        } else {
            if (!e->in_notify) push_undo_range(e, lo, std::min(hi, n), std::min(hi, n) - std::min(lo, n), false, &dead.vec());
            apply_range(lo, hi);
            if (hi > n) { CF c = d.cfs[d.end_cf]; cf_apply(c, snap); d.end_cf = d.cf_index(c); }
            e->modified = true;
        }
    } else {
        /* SCF_DEFAULT: the default format, and the text's if there is none yet */
        cf_apply(e->def_cf, snap);
        if (!n) { e->ins_cf = e->def_cf; d.end_cf = d.cf_index(e->def_cf); }
    }
    doc_changed(e, false);
    caret_update(e);
    dead.flush();
    return 1;
}
bool pf_size_ok(UINT cb) { return cb == PARAFORMAT_SIZE || cb == sizeof(PARAFORMAT2_); }
void pf_apply(PF &f, const PARAFORMAT2_ *p)
{
    DWORD m = p->dwMask;
    if (p->cbSize == PARAFORMAT_SIZE) m &= PFM_ALL;
    if (m & PFM_STARTINDENT) { int left = f.start + f.offset; f.start = p->dxStartIndent; f.offset = left - f.start; }
    if (m & PFM_OFFSETINDENT) { int left = f.start + f.offset; f.start += p->dxStartIndent; f.offset = left - f.start; }
    if (m & PFM_OFFSET) f.offset = p->dxOffset;
    if (m & PFM_RIGHTINDENT) f.right = p->dxRightIndent;
    /* PFA_LEFT..PFA_JUSTIFY and the PFA_FULL_* / PFA_SNAP_GRID values (5..8) are kept as given */
    if (m & PFM_ALIGNMENT) f.align = p->wAlignment >= 1 && p->wAlignment <= 8 ? p->wAlignment : (WORD)PFA_LEFT;
    if (m & PFM_TABSTOPS) { f.ntabs = (int16_t)std::max<int>(0, std::min<int>(32, p->cTabCount)); for (int i = 0; i < f.ntabs; i++) f.tabs[i] = p->rgxTabs[i] & 0xFFFFFF; }
    if (m & PFM_NUMBERING) f.numbering = p->wNumbering;
    if (m & PFM_RTLPARA) f.effects = (uint16_t)((f.effects & ~0x1) | (p->wEffects & 0x1));
    if (p->cbSize == sizeof(PARAFORMAT2_)) {
        if (m & PFM_SPACEBEFORE) f.before = p->dySpaceBefore;
        if (m & PFM_SPACEAFTER) f.after = p->dySpaceAfter;
        if (m & PFM_LINESPACING) { f.rule = p->bLineSpacingRule; f.spacing = p->dyLineSpacing; }
        if (m & PFM_NUMBERINGSTYLE) f.numstyle = p->wNumberingStyle;
        if (m & PFM_NUMBERINGSTART) f.numstart = p->wNumberingStart;
        if (m & PFM_NUMBERINGTAB) f.numtab = p->wNumberingTab;
        DWORD em = m & PFM_EFFECTS & ~(DWORD)PFM_RTLPARA;
        f.effects = (uint16_t)((f.effects & ~(em >> 16)) | (p->wEffects & (em >> 16)));
    }
}
void pf_fill(const PF &f, PARAFORMAT2_ *p, DWORD mask)
{
    UINT cb = p->cbSize;
    p->dwMask = mask & (cb == PARAFORMAT_SIZE ? PFM_ALL : PFM_ALL2);
    p->wNumbering = f.numbering; p->wEffects = f.effects;
    p->dxStartIndent = f.start; p->dxRightIndent = f.right; p->dxOffset = f.offset;
    p->wAlignment = f.align; p->cTabCount = f.ntabs;
    for (int i = 0; i < 32; i++) p->rgxTabs[i] = i < f.ntabs ? f.tabs[i] : 0;
    if (cb == sizeof(PARAFORMAT2_)) {
        p->dySpaceBefore = f.before; p->dySpaceAfter = f.after; p->dyLineSpacing = f.spacing; p->sStyle = -1;
        p->bLineSpacingRule = f.rule; p->bOutlineLevel = 0; p->wShadingWeight = 0; p->wShadingStyle = 0;
        p->wNumberingStart = f.numstart; p->wNumberingStyle = f.numstyle; p->wNumberingTab = f.numtab;
        p->wBorderSpace = 0; p->wBorderWidth = 0; p->wBorders = 0;
    }
}
DWORD pf_diff(const PF &a, const PF &b)
{
    DWORD m = 0;
    if (a.start != b.start) m |= PFM_STARTINDENT | PFM_OFFSETINDENT;
    if (a.offset != b.offset) m |= PFM_OFFSET;
    if (a.right != b.right) m |= PFM_RIGHTINDENT;
    if (a.align != b.align) m |= PFM_ALIGNMENT;
    bool tabs = a.ntabs != b.ntabs;
    for (int i = 0; !tabs && i < a.ntabs; i++) if (a.tabs[i] != b.tabs[i]) tabs = true;
    if (tabs) m |= PFM_TABSTOPS;
    if (a.numbering != b.numbering) m |= PFM_NUMBERING;
    if ((a.effects ^ b.effects) & 1) m |= PFM_RTLPARA;
    if (a.before != b.before) m |= PFM_SPACEBEFORE;
    if (a.after != b.after) m |= PFM_SPACEAFTER;
    if (a.rule != b.rule || a.spacing != b.spacing) m |= PFM_LINESPACING;
    if (a.numstyle != b.numstyle) m |= PFM_NUMBERINGSTYLE;
    if (a.numstart != b.numstart) m |= PFM_NUMBERINGSTART;
    if (a.numtab != b.numtab) m |= PFM_NUMBERINGTAB;
    return m;
}
/* the paragraph marks (indices, len() for the final paragraph) the selection touches */
std::vector<int> sel_paras(re *e)
{
    std::vector<int> v;
    int n = len(e), lo = std::min(sel_lo(e), n), hi = std::min(sel_hi(e), n);
    bool final_mark = sel_hi(e) > n;
    int ps, pe;
    e->d.para_of(lo, &ps, &pe);
    v.push_back(pe);
    while (pe < n && (pe + 1 < hi || (final_mark && pe + 1 <= n))) {
        e->d.para_of(pe + 1, &ps, &pe);
        v.push_back(pe);
    }
    return v;
}
LRESULT get_para_format(re *e, PARAFORMAT2_ *p)
{
    uint32_t cb = 0;
    if (!p || !tt_peek_u32(p, &cb) || !pf_size_ok(cb) || !tt_mem_writable(p, cb)) return 0;
    DWORD full = cb == PARAFORMAT_SIZE ? PFM_ALL : PFM_ALL2;
    std::vector<int> ps = sel_paras(e);
    const PF &first = e->d.para_pf(ps[0]);
    DWORD mask = full;
    for (size_t i = 1; i < ps.size(); i++) mask &= ~pf_diff(first, e->d.para_pf(ps[i]));
    PARAFORMAT2_ out = {};
    out.cbSize = cb;
    pf_fill(first, &out, mask);
    return tt_probe_poke_copy(p, &out, cb) ? out.dwMask : 0;
}
LRESULT set_para_format(re *e, const PARAFORMAT2_ *p)
{
    uint32_t cb = 0;
    if (!p || !tt_peek_u32(p, &cb) || !pf_size_ok(cb) || !tt_mem_readable(p, cb)) return 0;
    PARAFORMAT2_ snap = {};
    if (!tt_probe_peek_copy(&snap, p, cb)) return 0;
    snap.cbSize = cb;
    doc &d = e->d;
    DeadOleGuard dead;
    auto paras = sel_paras(e);
    if (!e->in_notify) {
        int plo = paras.empty() ? 0 : std::min(paras.front(), d.size());
        int phi = paras.empty() ? 0 : std::min(paras.back() + 1, d.size());
        push_undo_range(e, plo, phi, phi - plo, false, &dead.vec());
    }
    for (int pe : paras) {
        PF f = d.para_pf(pe);
        pf_apply(f, &snap);
        uint16_t i = d.pf_index(f);
        if (pe < d.size()) d.pf[(size_t)pe] = i; else d.end_pf = i;
        if (!d.size()) e->def_pf = f;   /* Win11: on an empty control it becomes the format later WM_SETTEXT text gets */
    }
    /* unlike EM_SETCHARFORMAT, EM_SETPARAFORMAT leaves EM_GETMODIFY alone (Windows) */
    doc_changed(e, false);
    caret_update(e);
    dead.flush();
    return 1;
}

/* ------------------------------------------------------------------ text in/out messages */

LRESULT get_text_ex(re *e, const GETTEXTEX_ *gt, void *buf)
{
    GETTEXTEX_ g{};
    if (!gt || !buf || !tt_mem_readable(gt, sizeof *gt) || !tt_probe_peek_copy(&g, gt, sizeof g)) return 0;
    if (!g.cb) return 0;
    if (g.defchar && g.codepage == 1200) return 0;
    bool use_crlf = (g.flags & GT_USECRLF) != 0;
    std::u16string s = (g.flags & GT_SELECTION) ? range_text(e, sel_lo(e), sel_hi(e), use_crlf, false, (g.flags & GT_NOHIDDENTEXT) != 0, use_crlf)
                                                : range_text(e, 0, len(e), use_crlf, false, (g.flags & GT_NOHIDDENTEXT) != 0, use_crlf);
    if (g.codepage == 1200) {
        size_t n = (size_t)g.cb / 2u;
        if (!n) return 0;
        size_t k = std::min(s.size(), n - 1u);
        if (k > 0 && k < s.size() && s[k - 1] == u'\r' && s[k] == u'\n') k--;
        if (!tt_mem_writable(buf, (k + 1u) * 2u)) return 0;
        if (k && !tt_probe_poke_copy(buf, s.data(), k * 2u)) return 0;
        WCHAR nul = 0;
        if (!tt_probe_poke_copy((WCHAR *)buf + k, &nul, sizeof(nul))) return 0;
        return (LRESULT)k;
    }
    std::string a = cp_encode(tt_cp_resolve(g.codepage), s);
    size_t k = std::min(a.size(), (size_t)g.cb - 1u);
    if (k > 0 && k < a.size() && a[k - 1] == '\r' && a[k] == '\n') k--;
    if (!tt_mem_writable(buf, k + 1u)) return 0;
    if (k && !tt_probe_poke_copy(buf, a.data(), k)) return 0;
    char nul = 0;
    if (!tt_probe_poke_copy((char *)buf + k, &nul, 1)) return 0;
    if (g.useddef && tt_mem_writable(g.useddef, sizeof *g.useddef)) {
        BOOL f = FALSE;
        (void)tt_probe_poke_copy(g.useddef, &f, sizeof f);
    }
    return (LRESULT)k;
}
LRESULT get_text_length_ex(re *e, const GETTEXTLENGTHEX_ *gl)
{
    GETTEXTLENGTHEX_ g{};
    if (!gl || !tt_mem_readable(gl, sizeof *gl) || !tt_probe_peek_copy(&g, gl, sizeof g)) return E_INVALIDARG_;
    if ((g.flags & GTL_NUMCHARS) && (g.flags & GTL_NUMBYTES)) return E_INVALIDARG_;
    std::u16string s = range_text(e, 0, len(e), (g.flags & GTL_USECRLF) != 0, false);
    if ((g.flags & GTL_NUMBYTES) && !(g.flags & GTL_PRECISE)) {
        UINT cp = tt_cp_resolve(g.codepage);
        if (cp == 65001) return (LRESULT)s.size() * 3;
        return (LRESULT)s.size() * 2;
    }
    if ((g.flags & GTL_NUMBYTES) || ((g.flags & GTL_PRECISE) && !(g.flags & GTL_NUMCHARS))) {
        if (g.codepage == 1200) return (LRESULT)s.size() * 2;
        return (LRESULT)cp_encode(tt_cp_resolve(g.codepage), s).size();
    }
    return (LRESULT)s.size();
}
LRESULT set_text_ex(re *e, const SETTEXTEX_ *st, const void *text)
{
    SETTEXTEX_ st_snap{};
    if (!re_peek(st, &st_snap)) return 0;
    bool sel = (st_snap.flags & ST_SELECTION) != 0, keep = (st_snap.flags & ST_KEEPUNDO) != 0;
    char first_ch = 0;
    if (text && re_peek((const char *)text, &first_ch) && first_ch == '{') {
        std::string raw;
        if (!tt_peek_guest_astr((const char *)text, raw)) return 0;
        if (is_rtf(raw.data(), raw.size() < 6 ? raw.size() : 6)) {
            int r = load_rtf(e, raw.data(), raw.size(), sel, keep);
            if (r < 0) return 0;
            if (!sel) e->modified = keep;
            return sel ? r : 1;
        }
    }
    std::u16string s;
    if (text) {
        if (st_snap.codepage == 1200) {
            if (!tt_peek_guest_wstr((const WCHAR *)text, s)) return 0;
        } else {
            const char *a = (const char *)text;
            std::string raw;
            if (!tt_peek_guest_astr(a, raw)) return 0;
            const char *rp = raw.data();
            size_t rn = raw.size();
            if (rn >= 3 && (unsigned char)rp[0] == 0xEF && (unsigned char)rp[1] == 0xBB && (unsigned char)rp[2] == 0xBF) { rp += 3; rn -= 3; s = cp_decode(65001, rp, rn); }
            else s = cp_decode(tt_cp_resolve(st_snap.codepage), rp, rn);
        }
    }
    if (sel) {
        int lo = sel_lo(e);
        if (s.empty() && lo == sel_hi(e)) return 0;
        insert_text(e, s, true, false, false);
        return (LRESULT)(e->caret - lo);
    }
    set_document(e, text_doc(e, s), keep);
    e->modified = keep;
    return 1;
}

/* read the whole stream; tracks UTF-8 BOM split-chunk byte count (Win11 EM_STREAMIN parity) */
bool stream_read(EDITSTREAM_ *es, DWORD (WINAPI *cb)(DWORD_PTR, BYTE *, LONG, LONG *), DWORD_PTR cookie,
                 tt::TryBuf *out, size_t *utf8_stream_bytes = nullptr, DWORD *err_out = nullptr)
{
    struct ReStreamInStage {
        BYTE chunk[4096];
        LONG got;
    };
    auto *st = (ReStreamInStage *)tt_heap_alloc(sizeof(ReStreamInStage), false);
    if (!st) {
        tt_poke(&es->error, (DWORD)E_OUTOFMEMORY);
        if (err_out) *err_out = (DWORD)E_OUTOFMEMORY;
        return false;
    }
    tt::UnwindUndo st_undo(st, tt_heap_free);
    bool first_chunk = true, is_utf8_bom = false;
    size_t carry = 0, counted = 0;
    for (;;) {
        st->got = 0;
        DWORD r;
        { tt::AppCall app; r = cb(cookie, st->chunk, (LONG)sizeof(st->chunk), &st->got); }
        if (r) { tt_poke(&es->error, r); if (err_out) *err_out = r; break; }
        LONG got = st->got;
        if (got <= 0) break;
        size_t n = (size_t)std::min<LONG>(got, (LONG)sizeof(st->chunk));
        if (first_chunk) {
            first_chunk = false;
            is_utf8_bom = (n >= 3 && st->chunk[0] == 0xEF && st->chunk[1] == 0xBB && st->chunk[2] == 0xBF);
        }
        if (is_utf8_bom) {
            /* compute trailing incomplete UTF-8 sequence carried across this chunk boundary */
            size_t tail = 0;
            size_t start = (!out->size() && n >= 3) ? 3 : 0;
            size_t i = start;
            if (carry) {
                while (i < n && (st->chunk[i] & 0xC0) == 0x80 && carry > 0) { i++; carry--; }
                if (i < n) carry = 0;
            }
            while (i < n) {
                unsigned char b = st->chunk[i];
                size_t need = (b < 0xC0) ? 1 : (b < 0xE0) ? 2 : (b < 0xF0) ? 3 : 4;
                if (i + need > n) { tail = n - i; carry = need - tail; break; }
                i += need;
            }
            counted += n - tail;
        }
        if (!out->append(st->chunk, n)) {
            st_undo.end();
            tt_heap_free(st);
            tt_poke(&es->error, (DWORD)E_OUTOFMEMORY);
            if (err_out) *err_out = (DWORD)E_OUTOFMEMORY;
            return false;
        }
    }
    st_undo.end();
    tt_heap_free(st);
    if (utf8_stream_bytes) *utf8_stream_bytes = is_utf8_bom ? counted : out->size();
    return true;
}
LRESULT stream_in(re *e, WPARAM fmt, EDITSTREAM_ *es)
{
    EDITSTREAM_ snap{};
    if (!es || !tt_mem_writable(es, sizeof *es) || !tt_peek_copy(&snap, es, sizeof snap) ||
        !tt_code_callable((const void *)snap.callback)) return 0;
    if (!tt_poke(&es->error, (DWORD)0)) return 0;
    std::unique_ptr<tt::TryBuf> data(new (std::nothrow) tt::TryBuf());
    if (!data) { tt_poke(&es->error, (DWORD)E_OUTOFMEMORY); return 0; }
    tt::UnwindUndo data_undo(data.get(), [](void *p) { delete (tt::TryBuf *)p; });
    size_t counted = 0;
    DWORD stream_err = 0;
    if (!stream_read(es, snap.callback, snap.cookie, data.get(), &counted, &stream_err)) return 0;
    if (e->dead) return 0;
    const char *raw = data->size() ? data->data() : "";
    bool sel = (fmt & SFF_SELECTION) != 0;
    int kind = (int)(fmt & 0xF);
    if (kind == SF_RTF || kind == SF_RTFNOOBJS) {
        bool v1_brace = false;
        if (e->version == 1 && data->size()) {
            size_t i = 0;
            while (i < data->size() && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n')) i++;
            v1_brace = (i < data->size() && raw[i] == '{');
        }
        if (!is_rtf(raw, data->size()) && !v1_brace) {
            /* not RTF: an error, the text is gone (the selection, or everything) */
            tt_poke(&es->error, (DWORD)-16);
            if (sel) delete_sel(e, true);
            else set_document(e, text_doc(e, u""), false);
            return 0;
        }
        DWORD rtf_err = 0;
        int r = load_rtf(e, raw, data->size(), sel, false, &rtf_err, v1_brace);
        if (rtf_err && !stream_err) tt_poke(&es->error, rtf_err);
        if (r >= 0) e->modified = true;   /* unlike WM_SETTEXT, a stream marks the text modified (Windows) */
        return r < 0 ? 0 : r;
    }
    size_t data_sz = data->size();
    std::u16string s;
    if (fmt & SF_UNICODE) s.assign((const char16_t *)raw, data_sz / 2);
    else {
        const char *a = raw;
        size_t n = data_sz;
        unsigned cp = tt_cp_resolve((fmt & SF_USECODEPAGE) ? (unsigned)((fmt >> 16) & 0xFFFFu) : 0);
        if (n >= 3 && (unsigned char)a[0] == 0xEF && (unsigned char)a[1] == 0xBB && (unsigned char)a[2] == 0xBF) { a += 3; n -= 3; cp = 65001; }
        s = cp_decode(cp, a, n);
    }
    data_undo.end();
    data.reset();
    for (auto &c : s) if (!c) c = u' ';
    if (sel) insert_text(e, s, true, false, false);
    else set_document(e, text_doc(e, s), false);
    e->modified = true;
    return (LRESULT)((fmt & SF_UNICODE) ? data_sz : counted);
}
LRESULT stream_out(re *e, WPARAM fmt, EDITSTREAM_ *es)
{
    EDITSTREAM_ snap{};
    if (!es || !tt_mem_writable(es, sizeof *es) || !tt_peek_copy(&snap, es, sizeof snap) ||
        !tt_code_callable((const void *)snap.callback)) return 0;
    if (!tt_poke(&es->error, (DWORD)0)) return 0;
    bool sel = (fmt & SFF_SELECTION) != 0;
    int lo = sel ? sel_lo(e) : 0, hi = sel ? sel_hi(e) : len(e) + 1;
    int kind = (int)(fmt & 0xF);
    std::unique_ptr<std::string> out(new (std::nothrow) std::string());
    if (!out) { tt_poke(&es->error, (DWORD)E_OUTOFMEMORY); return 0; }
    if (kind == SF_RTF || kind == SF_RTFNOOBJS) {
        *out = rtf_write(e->d, lo, hi);
        out->push_back('\0');
    }
    else {
        std::u16string s = range_text(e, lo, sel ? hi : len(e), true, sel);
        if (fmt & SF_UNICODE) out->assign((const char *)s.data(), s.size() * 2);
        else *out = cp_encode(tt_cp_resolve((fmt & SF_USECODEPAGE) ? (unsigned)((fmt >> 16) & 0xFFFFu) : 0), s);
    }
    struct ReStreamOutStage {
        BYTE chunk[4096];
        LONG done;
    };
    auto *st = (ReStreamOutStage *)tt_heap_alloc(sizeof(ReStreamOutStage), false);
    if (!st) { tt_poke(&es->error, (DWORD)E_OUTOFMEMORY); return 0; }
    tt::UnwindUndo out_undo(out.get(), [](void *p) { delete (std::string *)p; });
    tt::UnwindUndo st_undo(st, tt_heap_free);
    LRESULT written = 0;
    size_t pos = 0;
    while (pos < out->size()) {
        LONG chunk = (LONG)std::min<size_t>(sizeof(st->chunk), out->size() - pos);
        memcpy(st->chunk, &(*out)[pos], (size_t)chunk);
        st->done = chunk;
        DWORD r;
        { tt::AppCall app; r = snap.callback(snap.cookie, st->chunk, chunk, &st->done); }
        if (r) { tt_poke(&es->error, r); break; }
        LONG done = st->done;
        if (done > chunk) done = chunk;
        if (done < chunk) { if (done <= 0) tt_poke(&es->error, (DWORD)-1); break; }   /* a short write ends the stream */
        written += done;
        pos += (size_t)done;
    }
    st_undo.end();
    tt_heap_free(st);
    return written;
}

/* ------------------------------------------------------------------ selection rules */

/* EM_SETSEL/EM_EXSETSEL: the selection end after Windows' rules (see Wine's tests) */
int set_selection(re *e, int from, int to)
{
    int n = len(e);
    int eol_len = (e->version == 1) ? 2 : 1;
    int lim = n + eol_len;
    if (from < 0) from = -1;
    if (to < 0) to = -1;
    if (from == 0 && to == -1) { set_sel(e, 0, lim); return lim; }
    if (from == to && (to < 0 || to > n)) { set_sel(e, n, n); return n; }
    if (from < 0) {   /* Windows: the selection collapses to its caret end */
        int c = std::min(e->caret, n);
        if (sel_lo(e) != sel_hi(e)) set_sel(e, c, c);
        return c;
    }
    if (to < 0) to = lim;
    bool back = from > to;   /* cpMin > cpMax: the caret goes to cpMax, the start */
    if (back) std::swap(from, to);
    if (e->version == 1) {
        if (from > n) from = n;
        if (to == n + 1) to = n;
        else if (to > lim) to = lim;
    } else {
        if (from > n) { set_sel(e, n, n); return n; }
        if (to > n) to = n + 1;
    }
    if (back) set_sel(e, to, from); else set_sel(e, from, to);
    return to;
}

/* ------------------------------------------------------------------ clipboard */

UINT rtf_format()
{
    static UINT f;
    if (!f) { UI("user32", RegisterClipboardFormatW, UINT (WINAPI *)(const WCHAR *)); f = RegisterClipboardFormatW_((const WCHAR *)u"Rich Text Format"); }
    return f;
}
void copy_sel(re *e)
{
    int lo = sel_lo(e), hi = sel_hi(e);
    if (lo == hi) return;
    UI("user32", OpenClipboard, BOOL (WINAPI *)(HWND));
    UI("user32", EmptyClipboard, BOOL (WINAPI *)(void));
    UI("user32", SetClipboardData, HANDLE (WINAPI *)(UINT, HANDLE));
    UI("user32", CloseClipboard, BOOL (WINAPI *)(void));
    if (!OpenClipboard_(e->hwnd)) return;
    EmptyClipboard_();
    std::u16string s = range_text(e, lo, hi, true, false);   /* the final paragraph mark is not copied as text (Windows) */
    HANDLE g = tt_GlobalAlloc(2, (s.size() + 1) * 2);
    if (g) {
        if (void *p = tt_GlobalLock(g)) {
            memcpy(p, s.c_str(), (s.size() + 1) * 2);
            tt_GlobalUnlock(g);
            if (!SetClipboardData_(13 /* CF_UNICODETEXT */, g)) tt_GlobalFree(g);
        } else tt_GlobalFree(g);
    }
    std::string r = rtf_write(e->d, lo, hi);
    HANDLE g2 = tt_GlobalAlloc(2, r.size() + 1);
    if (g2) {
        if (void *p = tt_GlobalLock(g2)) {
            memcpy(p, r.c_str(), r.size() + 1);
            tt_GlobalUnlock(g2);
            if (!SetClipboardData_(rtf_format(), g2)) tt_GlobalFree(g2);
        } else tt_GlobalFree(g2);
    }
    CloseClipboard_();
}
bool can_paste()
{
    UI("user32", IsClipboardFormatAvailable, BOOL (WINAPI *)(UINT));
    return IsClipboardFormatAvailable_(13) || IsClipboardFormatAvailable_(1) || IsClipboardFormatAvailable_(rtf_format());
}
void paste(re *e, UINT format)
{
    if (readonly(e)) { UI("user32", MessageBeep, BOOL (WINAPI *)(UINT)); MessageBeep_(0); return; }
    UI("user32", OpenClipboard, BOOL (WINAPI *)(HWND));
    UI("user32", GetClipboardData, HANDLE (WINAPI *)(UINT));
    UI("user32", CloseClipboard, BOOL (WINAPI *)(void));
    if (!OpenClipboard_(e->hwnd)) return;
    std::string rtf;
    std::u16string text;
    bool have_text = false;
    if ((!format || format == rtf_format()) && (e->text_mode & TM_RICHTEXT)) {
        if (HANDLE g = GetClipboardData_(rtf_format())) {
            SIZE_T bytes = tt_GlobalSize(g);
            if (const char *p = (const char *)tt_GlobalLock(g)) {
                size_t rlen = 0;
                if (tt_safe_strnlen(p, 1, bytes, &rlen) && tt::try_str_reset_resize(rtf, rlen)) {
                    if (rlen && !tt_peek_copy(rtf.data(), p, rlen)) rtf.clear();
                }
                tt_GlobalUnlock(g);
            }
        }
    }
    if (rtf.empty()) {
        if (HANDLE g = GetClipboardData_(13)) {
            SIZE_T bytes = tt_GlobalSize(g);
            if (const char16_t *p = (const char16_t *)tt_GlobalLock(g)) {
                size_t wmax = bytes / sizeof(char16_t), wlen = 0;
                if (tt_safe_wcsnlen((const WCHAR *)p, wmax, &wlen) && tt::try_str_reset_resize(text, wlen)) {
                    if (!wlen || tt_peek_copy(text.data(), p, wlen * sizeof(char16_t))) have_text = true;
                    else text.clear();
                }
                tt_GlobalUnlock(g);
            }
        }
    }
    CloseClipboard_();
    if (!rtf.empty() && is_rtf(rtf.data(), rtf.size())) { load_rtf(e, rtf.data(), rtf.size(), true, true); e->modified = true; return; }
    if (have_text) insert_text(e, text, true, false, true);
}

/* ------------------------------------------------------------------ undo */

bool do_undo(re *e, bool redo)
{
    if (e->undo_disabled || e->undo_suspended) return false;
    auto &from = redo ? e->redo : e->undo;
    auto &to = redo ? e->undo : e->redo;
    /* msftedit (Win11 RICHEDIT50W): nothing to undo is a failure; riched20 repeats the last result */
    if (from.empty()) return e->version >= 4 ? false : redo ? e->last_redo_status : e->last_undo_status;
    undo_rec s = std::move(from.back());
    from.pop_back();
    if (s.kind == UNDO_FULL) {
        undo_rec inv;
        inv.kind = UNDO_FULL;
        inv.full_doc = std::move(e->d);
        inv.anchor = e->anchor;
        inv.caret = e->caret;
        inv.ole_objs = std::move(e->ole_objs);
        if (tt::try_deque_push_ok(to)) {
            to.push_back(std::move(inv));
        } else {
            std::vector<re_ole_item> dead;
            re_ole_detach_vec(inv.ole_objs, dead);
            re_ole_release_items(dead);
        }
        e->d = std::move(s.full_doc);
        e->ole_objs = std::move(s.ole_objs);
        ole_pos_rebuild(e);
        free_fonts(e);
    } else {
        doc &d = e->d;
        int n = d.size();
        int pos = std::clamp(s.pos, 0, n);
        int cur_len = std::clamp(s.new_len, 0, n - pos);
        int old_len = (int)s.old_text.size();
        undo_rec inv;
        inv.kind = UNDO_RANGE;
        inv.pos = pos;
        inv.new_len = old_len;
        inv.old_text = d.text.substr((size_t)pos, (size_t)cur_len);
        inv.old_cf.assign(d.cf.begin() + pos, d.cf.begin() + pos + cur_len);
        inv.old_pf.assign(d.pf.begin() + pos, d.pf.begin() + pos + cur_len);
        inv.old_end_cf = d.end_cf;
        inv.old_end_pf = d.end_pf;
        inv.anchor = e->anchor;
        inv.caret = e->caret;
        if (!e->ole_objs.empty() || !s.ole_objs.empty()) {
            size_t obj_before = ole_lower_bound(e, pos);
            size_t end_cur = std::min(ole_lower_bound(e, pos + cur_len), e->ole_objs.size());
            if (obj_before < end_cur) {
                inv.ole_objs.assign(e->ole_objs.begin() + (ptrdiff_t)obj_before, e->ole_objs.begin() + (ptrdiff_t)end_cur);
                e->ole_objs.erase(e->ole_objs.begin() + (ptrdiff_t)obj_before, e->ole_objs.begin() + (ptrdiff_t)end_cur);
                e->ole_pos.erase(e->ole_pos.begin() + (ptrdiff_t)obj_before, e->ole_pos.begin() + (ptrdiff_t)end_cur);
            }
            int delta = old_len - cur_len;
            if (delta != 0) {
                for (size_t i = obj_before; i < e->ole_pos.size(); i++) e->ole_pos[i] += delta;
            }
            if (!s.ole_objs.empty()) {
                size_t ins_at = std::min(obj_before, e->ole_objs.size());
                e->ole_objs.insert(e->ole_objs.begin() + (ptrdiff_t)ins_at, s.ole_objs.begin(), s.ole_objs.end());
                std::vector<int> old_pos;
                for (size_t i = 0; i < s.old_text.size(); i++)
                    if (s.old_text[i] == 0xFFFC) old_pos.push_back(pos + (int)i);
                if (old_pos.size() == s.ole_objs.size())
                    e->ole_pos.insert(e->ole_pos.begin() + (ptrdiff_t)ins_at, old_pos.begin(), old_pos.end());
                else
                    e->ole_pos.clear();
            }
        }
        uint16_t max_cf = d.cfs.empty() ? 0 : (uint16_t)(d.cfs.size() - 1);
        uint16_t max_pf = d.pfs.empty() ? 0 : (uint16_t)(d.pfs.size() - 1);
        for (uint16_t &c : s.old_cf) if (c > max_cf) c = 0;
        for (uint16_t &p : s.old_pf) if (p > max_pf) p = 0;
        d.text.replace((size_t)pos, (size_t)cur_len, s.old_text);
        if (e->ole_pos.size() != e->ole_objs.size()) ole_pos_rebuild(e);
        auto replace_vec = [&](std::vector<uint16_t> &dst, const std::vector<uint16_t> &src) {
            size_t dn = (size_t)cur_len, in = src.size();
            if (in > dn) {
                size_t grow = in - dn;
                (void)tt::try_vec_grow(dst, dst.size() + grow);
                dst.insert(dst.begin() + pos + cur_len, grow, 0);
            } else if (dn > in) {
                dst.erase(dst.begin() + pos + (ptrdiff_t)in, dst.begin() + pos + cur_len);
            }
            if (in) memcpy(dst.data() + pos, src.data(), in * sizeof(uint16_t));
        };
        replace_vec(d.cf, s.old_cf);
        replace_vec(d.pf, s.old_pf);
        d.end_cf = s.old_end_cf <= max_cf ? s.old_end_cf : 0;
        d.end_pf = s.old_end_pf <= max_pf ? s.old_end_pf : 0;
        tom_on_replace(e, pos, pos + cur_len, old_len);
        if (tt::try_deque_push_ok(to)) {
            to.push_back(std::move(inv));
        } else {
            std::vector<re_ole_item> dead;
            re_ole_detach_vec(inv.ole_objs, dead);
            re_ole_release_items(dead);
        }
    }
    e->layout_gen++;
    e->typing = false;
    set_sel_raw(e, s.anchor, s.caret);
    e->modified = true;
    doc_changed(e);
    if (e->dead) return true;
    if (!e->windowless && e->scroll_caret_pending < 1) e->scroll_caret_pending = 1;
    notify_selchange(e);
    if (redo) e->last_redo_status = true;
    else e->last_undo_status = true;
    return true;
}

/* ------------------------------------------------------------------ keyboard and mouse */

void beep() { UI("user32", MessageBeep, BOOL (WINAPI *)(UINT)); MessageBeep_(0); }
int word_left(re *e, int p)
{
    int n = len(e);
    if (p > n) p = n;
    if (e->wordbreak && n > 0 && tt_code_callable(e->wordbreak)) {
        typedef LONG (WINAPI *wb_t)(WCHAR *, int, int, int);
        wb_t fn = (wb_t)e->wordbreak;
        int ps, pe;
        e->d.para_of(p > 0 ? p - 1 : 0, &ps, &pe);
        int plen = pe - ps;
        if (plen > 0) {
            WCHAR *buf = (WCHAR *)tt_heap_alloc(((size_t)plen + 1) * sizeof(WCHAR), false);
            if (buf) {
                memcpy(buf, e->d.text.data() + ps, (size_t)plen * sizeof(WCHAR));
                buf[plen] = 0;
                int rel = std::clamp(p - ps, 0, plen);
                int cb = (int)std::min<size_t>((size_t)plen * sizeof(WCHAR), (size_t)0x7FFFFFFE);
                LONG r;
                {
                    tt::UnwindUndo buf_undo(buf, tt_heap_free);
                    tt::AppCall app;
                    r = fn(buf, rel, cb, 4 /* WB_MOVEWORDLEFT */);
                }
                tt_heap_free(buf);
                if (e->dead) return 0;
                return (int)std::clamp<int64_t>((int64_t)ps + (int64_t)r, 0, (int64_t)len(e));
            }
        }
    }
    if (p > 0 && e->d.text[(size_t)p - 1] == u'\r') return p - 1;
    while (p > 0 && !is_word_char(e->d.text[(size_t)p - 1]) && e->d.text[(size_t)p - 1] != u'\r') p--;
    while (p > 0 && is_word_char(e->d.text[(size_t)p - 1])) p--;
    return p;
}
int word_right(re *e, int p)
{
    int n = len(e);
    if (p < 0) p = 0;
    if (e->wordbreak && n > 0 && tt_code_callable(e->wordbreak)) {
        typedef LONG (WINAPI *wb_t)(WCHAR *, int, int, int);
        wb_t fn = (wb_t)e->wordbreak;
        int ps, pe;
        e->d.para_of(p, &ps, &pe);
        int plen = pe - ps;
        if (plen > 0) {
            WCHAR *buf = (WCHAR *)tt_heap_alloc(((size_t)plen + 1) * sizeof(WCHAR), false);
            if (buf) {
                memcpy(buf, e->d.text.data() + ps, (size_t)plen * sizeof(WCHAR));
                buf[plen] = 0;
                int rel = std::clamp(p - ps, 0, plen);
                int cb = (int)std::min<size_t>((size_t)plen * sizeof(WCHAR), (size_t)0x7FFFFFFE);
                LONG r;
                {
                    tt::UnwindUndo buf_undo(buf, tt_heap_free);
                    tt::AppCall app;
                    r = fn(buf, rel, cb, 5 /* WB_MOVEWORDRIGHT */);
                }
                tt_heap_free(buf);
                if (e->dead) return 0;
                return (int)std::clamp<int64_t>((int64_t)ps + (int64_t)r, 0, (int64_t)len(e));
            }
        }
    }
    if (p < n && e->d.text[(size_t)p] == u'\r') return p + 1;
    while (p < n && is_word_char(e->d.text[(size_t)p])) p++;
    while (p < n && !is_word_char(e->d.text[(size_t)p]) && e->d.text[(size_t)p] != u'\r') p++;
    return p;
}
void handle_enter(re *e, bool shift, bool ctrl);
void on_key_down(re *e, WPARAM vk)
{
    bool shift = key_down(0x10), ctrl = key_down(0x11);
    int n = len(e), c = std::min(e->caret, n);
    layout(e);
    int goal = e->goal_x;
    e->goal_x = -1;
    switch (vk) {
    case 0x25:   /* VK_LEFT */
        if (!shift && sel_lo(e) != sel_hi(e) && !ctrl) c = sel_lo(e);
        else c = ctrl ? word_left(e, c) : c > 0 ? c - 1 : 0;
        if (e->dead) return;
        break;
    case 0x27:   /* VK_RIGHT */
        if (!shift && sel_lo(e) != sel_hi(e) && !ctrl) c = std::min(sel_hi(e), n);
        else c = ctrl ? word_right(e, c) : c < n ? c + 1 : (shift ? n + 1 : n);
        if (e->dead) return;
        n = len(e);
        if (c > n && !shift) c = n;
        break;
    case 0x24: {   /* VK_HOME */
        if (ctrl) c = 0;
        else c = e->lines[(size_t)line_of(e, c)].start;
        break;
    }
    case 0x23: {   /* VK_END */
        if (ctrl) c = n;
        else {
            const line &L = e->lines[(size_t)line_of(e, c)];
            c = L.end;
            if (c > L.start && c - 1 < n && (e->d.text[(size_t)c - 1] == u'\r' || e->d.text[(size_t)c - 1] == 0x0B)) c--;
            else if (c < n && c > L.start) { /* wrapped line */ }
            if (c > n) c = n;
        }
        break;
    }
    case 0x26: case 0x28: case 0x21: case 0x22: {   /* VK_UP, VK_DOWN, VK_PRIOR, VK_NEXT */
        if (ctrl && (vk == 0x26 || vk == 0x28)) {
            int ps, pe;
            if (vk == 0x26) { e->d.para_of(c, &ps, &pe); c = c > ps ? ps : (ps > 0 ? (e->d.para_of(ps - 1, &ps, &pe), ps) : 0); }
            else { e->d.para_of(c, &ps, &pe); c = pe < n ? pe + 1 : n; }
            break;
        }
        int l = line_of(e, c);
        POINT p = pos_of(e, c);
        int x = goal >= 0 ? goal : p.x;
        RECT fr = format_rect(e);
        int nl = l;
        if (vk == 0x26) nl = l - 1;
        else if (vk == 0x28) nl = l + 1;
        else {
            int page = std::max(1, fr.bottom - fr.top);
            int target = e->lines[(size_t)l].y + (vk == 0x21 ? -page : page);
            nl = l;
            if (vk == 0x21) while (nl > 0 && e->lines[(size_t)nl].y > target) nl--;
            else while (nl + 1 < (int)e->lines.size() && e->lines[(size_t)nl].y < target) nl++;
            set_yscroll(e, e->yscroll + (vk == 0x21 ? -page : page), true);
        }
        if (nl < 0) { c = 0; break; }
        if (nl >= (int)e->lines.size()) { c = n; break; }
        POINT q = { x, fr.top + e->lines[(size_t)nl].y - e->yscroll + 1 };
        c = char_from(e, q);
        e->goal_x = x;
        break;
    }
    case 0x2E:   /* VK_DELETE */
        if (readonly(e)) { beep(); return; }
        if (shift) { copy_sel(e); delete_sel(e, true); return; }
        if (sel_lo(e) == sel_hi(e)) { if (c >= n) return; int target = ctrl ? word_right(e, c) : c + 1; if (e->dead) return; e->anchor = target; }
        delete_sel(e, true);
        return;
    case 0x08:   /* VK_BACK: a single character joins the typing undo group (Windows) */
        if (readonly(e)) { beep(); return; }
        if (sel_lo(e) == sel_hi(e)) {
            if (!c) return;
            int target = ctrl ? word_left(e, c) : c - 1;
            if (e->dead) return;
            e->anchor = target;
            delete_sel(e, true, !ctrl);
        } else delete_sel(e, true);
        return;
    case 0x0D: if (e->version != 1) handle_enter(e, shift, ctrl); return;   /* VK_RETURN */
    case 0x2D:   /* VK_INSERT */
        if (ctrl) copy_sel(e);
        else if (shift) paste(e, 0);
        return;
    case 'A': if (ctrl) { set_sel(e, 0, n + 1); } return;
    case 'C': if (ctrl) copy_sel(e); return;
    case 'X': if (ctrl) { if (readonly(e)) { beep(); return; } copy_sel(e); delete_sel(e, true); } return;
    case 'V': if (ctrl) paste(e, 0); return;
    case 'Z': if (ctrl) { if (!readonly(e)) do_undo(e, false); } return;
    case 'Y': if (ctrl) { if (!readonly(e)) do_undo(e, true); } return;
    case 0x09:   /* VK_TAB */
        if (e->dialog_mode && !ctrl && e->parent) send(e->parent, 0x0028 /* WM_NEXTDLGCTL */, shift, 0);
        return;
    case 0x1B:   /* VK_ESCAPE */
        if (e->dialog_mode && e->parent) post(e->parent, 0x0010 /* WM_CLOSE */, 0, 0);
        return;
    default: return;
    }
    int a = shift ? e->anchor : c;
    set_sel(e, a, c);
}
/* Enter. In dialog mode without ES_WANTRETURN it goes to the parent's default button: focus it (WM_NEXTDLGCTL) and
 * post it the key, as Windows does */
void handle_enter(re *e, bool shift, bool ctrl)
{
    HWND h = e->hwnd;
    if (e->dialog_mode && !(style_of(h) & ES_WANTRETURN) && !ctrl) {
        HWND p = e->parent;
        if (!p) return;
        LRESULT id = send(p, 0x0400 /* DM_GETDEFID */, 0, 0);
        if (e->dead || UI_HIWORD(id) != 0x534B /* DC_HASDEFID */) return;
        UI("user32", GetDlgItem, HWND (WINAPI *)(HWND, int));
        if (HWND def = GetDlgItem_(p, UI_LOWORD(id))) {
            send(p, 0x0028 /* WM_NEXTDLGCTL */, (WPARAM)def, TRUE);
            post(def, 0x0100 /* WM_KEYDOWN */, 0x0D, 0);
        }
        return;
    }
    if (!multiline(h)) return;
    if (readonly(e)) { beep(); return; }
    std::u16string nl = shift ? std::u16string(1, (char16_t)0x0B) : (e->version == 1 ? std::u16string(u"\r\n") : std::u16string(u"\r"));
    insert_text(e, nl, true, true, true);
}
void key_char(re *e, WPARAM ch)
{
    /* Enter is taken at WM_KEYDOWN in RichEdit 2.0+, and at WM_CHAR '\r' in RichEdit 1.0 (Win11) */
    if (e->version == 1 && ch == u'\r') { handle_enter(e, key_down(0x10), key_down(0x11)); return; }
    if (ch < 0x20 && ch != u'\t') return;
    if (readonly(e)) { beep(); return; }
    if (ch == u'\t' && e->dialog_mode && !key_down(0x11)) return;
    if (!insert_text(e, std::u16string(1, (char16_t)ch), true, true, true)) beep();
}
/* the link range at a client point, or false */
bool link_at(re *e, POINT pt, CHARRANGE_ *r)
{
    int c = char_under(e, pt);
    int n = len(e);
    if (c < 0 || c >= n) return false;
    const CF &cf = e->d.char_cf(c);
    if (!(cf.effects & CFE_LINK)) return false;
    int lo = c, hi = c + 1;
    while (lo > 0 && (e->d.char_cf(lo - 1).effects & CFE_LINK) && e->d.char_cf(lo - 1).url == cf.url && e->d.text[(size_t)lo - 1] != u'\r') lo--;
    while (hi < n && (e->d.char_cf(hi).effects & CFE_LINK) && e->d.char_cf(hi).url == cf.url && e->d.text[(size_t)hi] != u'\r') hi++;
    if (hi == n && (e->d.char_cf(n).effects & CFE_LINK) && e->d.char_cf(n).url == cf.url) hi++;
    r->cpMin = lo; r->cpMax = hi;
    return true;
}
/* EN_LINK for a mouse message over a link; true when the parent handled it */
bool link_notify(re *e, UINT m, WPARAM wp, LPARAM lp, POINT pt)
{
    if (!(e->event_mask & ENM_LINK)) return false;
    CHARRANGE_ r;
    if (!link_at(e, pt, &r)) return false;
    ENLINK_ el = {};
    el.msg = m; el.wParam = wp; el.lParam = lp; el.chrg = r;
    return send_notify(e, &el, EN_LINK) != 0 || e->dead;
}
void mouse_down(re *e, POINT pt, bool dbl)
{
    HWND h = e->hwnd;
    if (get_focus() != h) { set_focus(h); if (e->dead) return; }
    int c = char_from(e, pt);
    e->goal_x = -1;
    if (dbl) {
        int s = word_start(e, c), t = word_end(e, c);
        if (s == t && c < len(e)) t = c + 1;
        e->drag_words = true; e->drag_anchor = s; e->drag_anchor_end = t;
        set_sel(e, s, t);
    } else if (key_down(0x10)) {
        set_sel(e, e->anchor, c);
        e->drag_words = false;
    } else {
        e->drag_words = false; e->drag_anchor = c;
        set_sel(e, c, c);
    }
    if (e->dead) return;
    e->dragging = true;
    set_capture(h);
}
void mouse_move(re *e, POINT pt)
{
    if (!e->dragging) return;
    RECT fr = format_rect(e);
    if (is_multiline(e) && pt.y < fr.top) set_yscroll(e, e->yscroll - 8, true);
    else if (is_multiline(e) && pt.y >= fr.bottom) set_yscroll(e, e->yscroll + 8, true);
    int c = char_from(e, pt);
    if (e->drag_words) {
        if (c < e->drag_anchor) set_sel(e, e->drag_anchor_end, word_start(e, c));
        else set_sel(e, e->drag_anchor, word_end(e, c));
    } else set_sel(e, e->anchor, c);
}

/* ------------------------------------------------------------------ lines */

int line_index(re *e, int l)
{
    ensure_layout(e);
    if (l < 0) l = line_of(e, std::min(e->caret, len(e)));   /* any negative line: the caret's (Windows) */
    if (l < 0 || l >= (int)e->lines.size()) return -1;
    return e->lines[(size_t)l].start;
}
int line_length(re *e, int p)
{
    ensure_layout(e);
    int n = len(e);
    auto chars = [&](int l) {
        const line &L = e->lines[(size_t)l];
        int end = L.end;
        if (e->version == 1) {
            if (end > L.start && end - 1 < n && e->d.text[(size_t)end - 1] == u'\n') {
                end--;
                if (end > L.start && e->d.text[(size_t)end - 1] == u'\r') {
                    end--;
                    if (end > L.start && e->d.text[(size_t)end - 1] == u'\r') end--;
                }
            } else if (end > L.start && end - 1 < n && (e->d.text[(size_t)end - 1] == u'\r' || e->d.text[(size_t)end - 1] == 0x0B)) {
                end--;
            }
        } else {
            if (end > L.start && end - 1 < n && (e->d.text[(size_t)end - 1] == u'\r' || e->d.text[(size_t)end - 1] == 0x0B)) end--;
        }
        return std::make_pair(L.start, std::min(end, n));
    };
    if (p < 0) {   /* any negative position works as -1 (Windows) */
        int lo = sel_lo(e), hi = std::min(sel_hi(e), n);
        int l0 = line_of(e, lo), l1 = line_of(e, hi);
        auto a = chars(l0), b = chars(l1);
        if (l0 == l1) return (a.second - a.first) - (std::min(hi, a.second) - std::max(lo, a.first));
        return (lo - a.first) + (b.second - std::min(hi, b.second));
    }
    if (p < 0 || p > n) return 0;
    auto a = chars(line_of(e, p));
    return a.second - a.first;
}

/* ------------------------------------------------------------------ window procedure */

void apply_font(re *e, HANDLE font)
{
    UI("gdi32", GetObjectW, int (WINAPI *)(HANDLE, int, void *));
    UI("gdi32", GetTextMetricsW, BOOL (WINAPI *)(HDC, TEXTMETRICW_ *));
    UI("gdi32", GetStockObject, HANDLE (WINAPI *)(int));
    LOGFONTW_ lf = {};
    if (!font || !GetObjectW_(font, sizeof lf, &lf)) font = GetStockObject_(13 /* SYSTEM_FONT */), GetObjectW_(font, sizeof lf, &lf);
    int h_twips;
    if (lf.lfHeight < 0) h_twips = muldiv(-lf.lfHeight, 1440, e->dpi);
    else {
        window_dc wdc(e->hwnd, false);
        gdi g(wdc.dc);
        HANDLE old = g.select(font);
        TEXTMETRICW_ tm = {};
        GetTextMetricsW_(wdc.dc, &tm);
        g.select(old);
        h_twips = muldiv(tm.tmHeight - tm.tmInternalLeading > 0 ? tm.tmHeight - tm.tmInternalLeading : 12, 1440, e->dpi);
    }
    CHARFORMAT2W_ cf = {};
    cf.cbSize = sizeof cf;
    cf.dwMask = CFM_FACE | CFM_SIZE | CFM_CHARSET | CFM_BOLD | CFM_ITALIC | CFM_UNDERLINE | CFM_STRIKEOUT | CFM_WEIGHT;
    cf.dwEffects = (lf.lfWeight >= 600 ? (DWORD)CFE_BOLD : 0u) | (lf.lfItalic ? (DWORD)CFE_ITALIC : 0u) | (lf.lfUnderline ? (DWORD)CFE_UNDERLINE : 0u) | (lf.lfStrikeOut ? (DWORD)CFE_STRIKEOUT : 0u);
    cf.yHeight = h_twips;
    cf.bCharSet = lf.lfCharSet;
    cf.bPitchAndFamily = lf.lfPitchAndFamily;
    memcpy(cf.face, lf.lfFaceName, sizeof cf.face);
    cf.wWeight = (WORD)(lf.lfWeight ? lf.lfWeight : 400);
    cf_apply(e->def_cf, &cf);
    doc &d = e->d;
    for (size_t i = 0; i < d.cf.size(); i++) { CF c = d.cfs[d.cf[i]]; cf_apply(c, &cf); d.cf[i] = d.cf_index(c); }
    CF c = d.cfs[d.end_cf]; cf_apply(c, &cf); d.end_cf = d.cf_index(c);
    cf_apply(e->ins_cf, &cf);
}

void init(re *e, HWND h, int version)
{
    e->hwnd = h;
    e->version = version;
    DWORD st = style_of(h);
    e->options = (st & ECO_STYLES) | ((st & WS_VSCROLL) ? (DWORD)ES_AUTOVSCROLL : 0u)
               | (version != 1 && (st & WS_HSCROLL) ? (DWORD)ES_AUTOHSCROLL : 0u);
    if (version == 1 && (st & WS_VSCROLL)) {
        if (tt_window *w = tt_window_get(h)) w->style |= ES_AUTOVSCROLL;
    }
    e->want_vscroll = (st & WS_VSCROLL) != 0;
    e->want_hscroll = (st & WS_HSCROLL) != 0;
    e->no_wrap_v1 = (st & ES_AUTOHSCROLL) != 0;
    e->no_wrap_init = (st & (WS_HSCROLL | ES_AUTOHSCROLL)) != 0;
    window_dc wdc(h, false);
    UI("gdi32", GetDeviceCaps, int (WINAPI *)(HDC, int));
    if (wdc.dc) { int dpi = GetDeviceCaps_(wdc.dc, 90); if (dpi > 0) e->dpi = dpi; }
    e->def_cf = CF();
    e->def_cf.face = intern(u"System");
    e->def_cf.height = 200;
    apply_font(e, nullptr);
    e->def_cf.height = 200;   /* 10 points, as Windows' system font default */
    e->def_cf.weight = 400;
    e->def_cf.effects &= ~(DWORD)CFE_BOLD;
    e->d = doc();
    e->d.set_default_cf(e->def_cf);
    e->ins_cf = e->def_cf;
    e->def_pf = PF();
    if (st & 1 /* ES_CENTER */) e->def_pf.align = PFA_CENTER;
    else if (st & 2 /* ES_RIGHT */) e->def_pf.align = PFA_RIGHT;
    e->d.set_default_pf(e->def_pf);
    /* RichEdit 1.0 (riched32) wraps unless ES_AUTOHSCROLL; it is single-line only with ES_SINGLELINE? no: always multi-line capable */
}

LRESULT WINAPI re_proc_impl(HWND h, UINT m, WPARAM wp, LPARAM lp, int version)
{
    tt::CtlRef<re> er = tt::ctl_pin<re>(h);
    re *e = er.get();
    if (!e && m != 0x0081 /* WM_NCCREATE */) return defproc(h, m, wp, lp);
    switch (m) {
    case 0x0081: {   /* WM_NCCREATE */
        LRESULT r = defproc(h, m, wp, lp);
        if (!r) return r;
        constexpr size_t re_probe = sizeof(re) + 2u * ((sizeof(undo_rec) > 512u ? sizeof(undo_rec) : 512u) + 16u * sizeof(void *));
        if (!tt::try_alloc_probe(re_probe)) return FALSE;
        e = tt::ctl_attach<re>(h);
        if (!e) return FALSE;
        er = tt::CtlRef<re>(e);
        init(e, h, version);
        CREATESTRUCTW_ cs = {};
        if (read_createstruct(lp, &cs)) e->parent = cs.parent;
        return r;
    }
    case 0x0001: {   /* WM_CREATE: the window name is the initial text */
        tt_window *w = tt_window_get(h);
        if (w && w->title && w->title[0]) {
            std::u16string t((const char16_t *)w->title);
            set_document(e, text_doc(e, t), false);
        }
        relayout(e);
        if (e->want_vscroll) {
            UI("user32", ShowScrollBar, BOOL (WINAPI *)(HWND, int, BOOL));
            UI("user32", SetScrollInfo, int (WINAPI *)(HWND, int, const SCROLLINFO_ *, BOOL));
            if (style_of(h) & ES_DISABLENOSCROLL) {
                e->vscroll_shown = true;
                SCROLLINFO_ si = { sizeof si, 0x3u | 0x8u /* SIF_RANGE|SIF_PAGE|SIF_DISABLENOSCROLL */, 0, 1, 0, 0, 0 };
                SetScrollInfo_(h, 1, &si, TRUE);
                ShowScrollBar_(h, 1, TRUE);
            } else {
                e->vscroll_shown = false;
                ShowScrollBar_(h, 1, FALSE);
            }
        }
        return 0;
    }
    case 0x0082: set_scroll_dirty(e, false); tt::ctl_detach<re>(h); free_fonts(e); re_ole_cleanup(e); return defproc(h, m, wp, lp);   /* WM_NCDESTROY */
    case 0x0014: return 1;   /* WM_ERASEBKGND */
    case 0x000B: {   /* WM_SETREDRAW */
        e->redraw = wp != 0;
        if (!wp) set_scroll_dirty(e, e->scroll_dirty);
        LRESULT r = defproc(h, m, wp, lp);
        if (wp) { relayout(e); ensure_layout(e); invalidate(h); }
        return r;
    }
    case 0x000F: case 0x0318: ensure_layout(e); paint_with(h, wp, [&](HDC dc) { paint(e, dc); }); return 0;
    case 0x0005: if (e->redraw || e->version != 1) relayout(e); if (e->redraw) { ensure_layout(e); invalidate(h); } return 0;   /* WM_SIZE */
    case 0x007D: { LRESULT r = defproc(h, m, wp, lp); if (wp == (WPARAM)-16) relayout(e); invalidate(h); return r; }   /* WM_STYLECHANGED */
    case 0x000A: invalidate(h); return 0;   /* WM_ENABLE */
    case 0x0030: {   /* WM_SETFONT; NULL selects the system font (Windows: face "System") */
        UI("gdi32", GetStockObject, HANDLE (WINAPI *)(int));
        e->font = (HANDLE)wp;
        apply_font(e, wp ? (HANDLE)wp : GetStockObject_(13 /* SYSTEM_FONT */));
        doc_changed(e, false); caret_update(e); if (lp) invalidate(h); return 0;
    }
    case 0x0031: return (LRESULT)e->font;   /* WM_GETFONT */
    case 0x000C: {   /* WM_SETTEXT */
        const char *a = (const char *)lp;
        e->modified = false;   /* before the notifications: their handlers see unmodified text */
        size_t alen = 0;
        if (a && tt_peek_len(a, &alen) && is_rtf(a, std::min<size_t>(alen, 6))) { load_rtf(e, a, alen, false, false); }
        else set_document(e, text_doc(e, from_param(e, (const void *)lp)), false);
        e->modified = false;
        return 1;
    }
    case 0x000D: {   /* WM_GETTEXT */
        std::u16string s = range_text(e, 0, len(e), true, false);
        return copy_out(e, s, (void *)lp, (long)wp, !unicode_window(h));
    }
    case 0x000E: {   /* WM_GETTEXTLENGTH */
        std::u16string s = range_text(e, 0, len(e), true, false);
        return unicode_window(h) ? (LRESULT)s.size() : (LRESULT)cp_encode(0, s).size();
    }
    case 0x0087: {   /* WM_GETDLGCODE */
        LRESULT code = 0x80 | 0x2 | 0x1;   /* DLGC_WANTCHARS | DLGC_WANTTAB | DLGC_WANTARROWS */
        if (lp) e->dialog_mode = true;
        if (multiline(h)) code |= 0x4;   /* DLGC_WANTMESSAGE */
        if (!(style_of(h) & ES_SAVESEL)) code |= 0x8;   /* DLGC_HASSETSEL */
        return code;
    }
    case 0x0007:   /* WM_SETFOCUS */
        e->focused = true;
        {
            UI("user32", CreateCaret, BOOL (WINAPI *)(HWND, HANDLE, int, int));
            UI("user32", ShowCaret, BOOL (WINAPI *)(HWND));
            ensure_layout(e);
            CreateCaret_(h, nullptr, 1, e->lines[(size_t)line_of(e, std::min(e->caret, len(e)))].h);
            caret_update(e);
            ShowCaret_(h);
        }
        invalidate(h);
        notify_cmd(e, EN_SETFOCUS);
        return 0;
    case 0x0008: {   /* WM_KILLFOCUS: also ends the typing undo group */
        e->focused = false;
        e->typing = false;
        UI("user32", DestroyCaret, BOOL (WINAPI *)(void));
        DestroyCaret_();
        if (style_of(h) & ES_SAVESEL) {}
        invalidate(h);
        notify_cmd(e, EN_KILLFOCUS);
        return 0;
    }
    case 0x0100: case 0x0104: {   /* WM_KEYDOWN, WM_SYSKEYDOWN */
        if (msg_filter(e, &m, &wp, &lp)) return 0;
        if (m == 0x0104) return defproc(h, m, wp, lp);
        on_key_down(e, wp);
        return 0;
    }
    case 0x0101: case 0x0105:   /* WM_KEYUP */
        if (msg_filter(e, &m, &wp, &lp)) return 0;
        return defproc(h, m, wp, lp);
    case 0x0102: {   /* WM_CHAR */
        if (msg_filter(e, &m, &wp, &lp)) return 0;
        key_char(e, wp);   /* UTF-16: posted so to builtin controls, translated by CallWindowProcA (bug: a 1252 decode for ANSI windows) */
        return 0;
    }
    case 0x0201: case 0x0203: case 0x0202: case 0x0200: case 0x0204: case 0x0205: case 0x0206: case 0x020A: {
        if (msg_filter(e, &m, &wp, &lp)) return 0;
        POINT pt = { (short)UI_LOWORD(lp), (short)UI_HIWORD(lp) };
        if (m != 0x020A && !(m == 0x0200 && e->dragging) && link_notify(e, m, wp, lp, pt)) {
            if (m == 0x0202 && e->dragging) { e->dragging = false; if (get_capture() == h) release_capture(); }
            return 0;
        }
        switch (m) {
        case 0x0201: mouse_down(e, pt, false); return 0;
        case 0x0203: mouse_down(e, pt, true); return 0;
        case 0x0202: if (e->dragging) { e->dragging = false; if (get_capture() == h) release_capture(); } return 0;
        case 0x0200: mouse_move(e, pt); return 0;
        case 0x020A: {   /* WM_MOUSEWHEEL */
            short delta = (short)UI_HIWORD(wp);
            if (UI_LOWORD(wp) & 0x0008 /* MK_CONTROL */) {
                int pct = (e->zoom_den > 0) ? (int)((int64_t)e->zoom_num * 100 / e->zoom_den) : 100;
                int npct = pct + (delta / 120) * 10;
                if (npct >= 10 && npct <= 500) {
                    e->zoom_num = npct;
                    e->zoom_den = 100;
                    free_fonts(e); relayout(e); invalidate(h);
                }
                return 0;
            }
            if (!multiline(h)) return 0;
            ensure_layout(e);
            int lh = e->lines.empty() ? 16 : e->lines[0].h;
            set_yscroll(e, e->yscroll - delta * 3 * lh / 120, true);
            caret_update(e);
            return 0;
        }
        }
        return defproc(h, m, wp, lp);
    }
    case 0x0020: {   /* WM_SETCURSOR: EN_LINK whatever the hit-test code; the cursor in the client area */
        if ((HWND)wp != h) return defproc(h, m, wp, lp);
        UI("user32", GetCursorPos, BOOL (WINAPI *)(POINT *));
        UI("user32", SetCursor, HANDLE (WINAPI *)(HANDLE));
        UI("user32", LoadCursorW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *));
        tt::GuestScratch<POINT> g_pt;
        POINT pt = {};
        if (g_pt && GetCursorPos_(g_pt.ptr)) {
            screen_to_client(h, g_pt.ptr);
            pt = *g_pt.ptr;
        }
        CHARRANGE_ r;
        if (link_at(e, pt, &r)) {
            if (e->event_mask & ENM_LINK) {
                ENLINK_ el = {};
                el.msg = m; el.wParam = 0; el.lParam = UI_MAKELONG((int16_t)pt.x, (int16_t)pt.y); el.chrg = r;
                if (send_notify(e, &el, EN_LINK) || e->dead) return TRUE;
            }
            if (UI_LOWORD(lp) != 1 /* HTCLIENT */) return defproc(h, m, wp, lp);
            SetCursor_(LoadCursorW_(nullptr, (const WCHAR *)(ULONG_PTR)32649 /* IDC_HAND */));
            return TRUE;
        }
        if (UI_LOWORD(lp) != 1 /* HTCLIENT */) return defproc(h, m, wp, lp);
        int c = char_under(e, pt);
        bool over_sel = c >= 0 && sel_lo(e) != sel_hi(e) && c >= sel_lo(e) && c < sel_hi(e);
        SetCursor_(LoadCursorW_(nullptr, (const WCHAR *)(ULONG_PTR)(over_sel ? 32512 /* IDC_ARROW */ : 32513 /* IDC_IBEAM */)));
        return TRUE;
    }
    case 0x0115: case 0x0114: {   /* WM_VSCROLL, WM_HSCROLL */
        bool v = m == 0x0115;
        ensure_layout(e);
        RECT fr = format_rect(e);
        int page = v ? fr.bottom - fr.top : fr.right - fr.left;
        int lh = e->lines.empty() ? 16 : e->lines[(size_t)first_visible(e)].h;
        int cur = v ? e->yscroll : e->xscroll, nw = cur;
        switch (UI_LOWORD(wp)) {
        case SB_LINEUP: nw = v ? (first_visible(e) > 0 && e->lines[(size_t)first_visible(e)].y == cur ? e->lines[(size_t)first_visible(e) - 1].y : e->lines[(size_t)first_visible(e)].y) : cur - 8; break;
        case SB_LINEDOWN: nw = v ? cur + lh : cur + 8; break;
        case SB_PAGEUP: nw = cur - page; break;
        case SB_PAGEDOWN: nw = cur + page; break;
        case SB_TOP: nw = 0; break;
        case SB_BOTTOM: nw = 0x7FFFFFF; break;
        case SB_THUMBTRACK: case SB_THUMBPOSITION: {
            UI("user32", GetScrollInfo, BOOL (WINAPI *)(HWND, int, SCROLLINFO_ *));
            SCROLLINFO_ si = { sizeof si, 0x10 /* SIF_TRACKPOS */, 0, 0, 0, 0, 0 };
            nw = GetScrollInfo_(h, v ? 1 : 0, &si) ? si.nTrackPos : (short)UI_HIWORD(wp);
            break;
        }
        default: return 0;
        }
        if (v) set_yscroll(e, nw, true); else set_xscroll(e, nw, true);
        caret_update(e);
        return 0;
    }
    case 0x0300: if (readonly(e)) { beep(); return 0; } copy_sel(e); delete_sel(e, true); return 0;   /* WM_CUT */
    case 0x0301: copy_sel(e); return 0;   /* WM_COPY */
    case 0x0302: paste(e, 0); return 0;   /* WM_PASTE */
    case 0x0303: delete_sel(e, true); return 0;   /* WM_CLEAR */
    case 0x0304: case EM_UNDO_: return do_undo(e, false);   /* WM_UNDO */
    case EM_REDO_: return do_undo(e, true);
    case EM_CANUNDO_: return !e->undo.empty();
    case EM_CANREDO_: return !e->redo.empty();
    case EM_EMPTYUNDOBUFFER_: re_ole_clear_undo(e); e->typing = false; e->undo_fresh = false; return 0;
    case EM_STOPGROUPTYPING_: e->typing = false; return 0;
    case EM_SETUNDOLIMIT_: {
        e->undo_limit = (int)wp < 0 ? 100 : (int)std::min<WPARAM>(wp, 0x7FFFFFFF);   /* a negative int: the default 100 */
        if (e->undo_limit > 0) { e->undo_disabled = false; e->last_undo_status = true; }
        if (!e->undo_limit) { e->last_undo_status = e->last_redo_status = false; e->undo_fresh = false; re_ole_clear_undo(e); e->typing = false; }
        else re_ole_trim_undo(e);
        return e->undo_limit;
    }
    case EM_GETUNDONAME_: case EM_GETREDONAME_: return 0;   /* UID_UNKNOWN */

    case EM_GETSEL_: {
        int lo = sel_lo(e), hi = sel_hi(e);
        if (wp) (void)re_poke((DWORD *)wp, (DWORD)lo);
        if (lp) (void)re_poke((DWORD *)lp, (DWORD)hi);
        return (lo > 0xFFFF || hi > 0xFFFF) ? -1 : UI_MAKELONG(lo, hi);
    }
    case EM_SETSEL_: { int r = set_selection(e, (int)(INT_PTR)wp, (int)(INT_PTR)lp); return r; }
    case EM_EXGETSEL_: { CHARRANGE_ cr = { sel_lo(e), sel_hi(e) }; if (lp) (void)re_poke((CHARRANGE_ *)lp, cr); return 0; }
    case EM_EXSETSEL_: { CHARRANGE_ cr{}; if (!re_peek((const CHARRANGE_ *)lp, &cr)) return sel_hi(e); return set_selection(e, cr.cpMin, cr.cpMax); }
    case EM_HIDESELECTION_: e->hidesel = wp != 0; invalidate(h); return 0;
    case EM_SELECTIONTYPE_: return re_selection_type(e);
    case EM_GETSELTEXT_: {
        if (!lp) return 0;
        std::u16string s = range_text(e, sel_lo(e), sel_hi(e), false, false, false, true);
        return copy_out(e, s, (void *)lp, 0x7FFFFFFF, !unicode_window(h));
    }
    case EM_GETTEXTRANGE_: {
        TEXTRANGE_ tr{};
        if (!re_peek((const TEXTRANGE_ *)lp, &tr) || !tr.text) return 0;
        int n = len(e), from = tr.chrg.cpMin, to = tr.chrg.cpMax;
        if (from < 0) return 0;
        if (to == -1 && from == 0) to = n;
        if (to < 0 || from >= to) return 0;
        if (to > n) to = n;
        if (from > n) return 0;
        std::u16string s = range_text(e, from, to, false, false, false, true);
        return copy_out(e, s, tr.text, 0x7FFFFFFF, !unicode_window(h));
    }
    case EM_REPLACESEL_: {
        if ((e->text_mode & TM_RICHTEXT) && lp) {
            bool is_u = unicode_window(h);
            if (!is_u) {
                const char *raw = (const char *)lp;
                size_t raw_len = 0;
                if (tt_peek_len(raw, &raw_len) && is_rtf(raw, raw_len < 6 ? raw_len : 6)) {
                    int r = load_rtf(e, raw, raw_len, true, wp != 0);
                    if (!wp) { std::vector<re_ole_item> dead; re_ole_clear_undo(e, &dead); re_ole_release_items(dead); }
                    if (r >= 0) return (LRESULT)r;
                }
            } else {
                const WCHAR *ws = (const WCHAR *)lp;
                size_t wlen = 0;
                if (tt_peek_len(ws, &wlen) && wlen >= 5) {
                    bool rtf_u = wlen >= 6 && ws[0] == '{' && ws[1] == '\\' && ws[2] == 'u' && ws[3] == 'r' && ws[4] == 't' && ws[5] == 'f';
                    bool rtf_a = ws[0] == '{' && ws[1] == '\\' && ws[2] == 'r' && ws[3] == 't' && ws[4] == 'f';
                    if (rtf_u || rtf_a) {
                        std::u16string u((const char16_t *)ws, wlen);
                        std::string enc = cp_encode(rtf_u ? 65001u : 0u, u);
                        int r = load_rtf(e, enc.data(), enc.size(), true, wp != 0);
                        if (!wp) { std::vector<re_ole_item> dead; re_ole_clear_undo(e, &dead); re_ole_release_items(dead); }
                        if (r >= 0) return (LRESULT)r;
                    }
                }
            }
        }
        std::u16string s = from_param(e, (const void *)lp);
        /* Win11: the text limit binds typing only; inserted text goes in whole and raises it (as WM_SETTEXT) */
        if (wp) {
            insert_text(e, s, true, false, false);
        } else {
            DeadOleGuard dead;
            re_ole_clear_undo(e, &dead.vec());
            insert_text(e, s, false, false, false);
            dead.flush();
        }
        if (e->dead) return 0;
        if (e->limit >= 0 && len(e) > e->limit) e->limit = len(e);
        /* Win11 (sweep292): ANSI controls (RichEdit20A/RICHEDIT) return input length; Unicode controls (RichEdit20W/RICHEDIT50W) return normalized length */
        return (LRESULT)(unicode_window(h) ? normalize(s, !is_multiline(e)).size() : s.size());
    }
    case EM_SETTEXTEX_: return set_text_ex(e, (const SETTEXTEX_ *)wp, (const void *)lp);
    case EM_GETTEXTEX_: return get_text_ex(e, (const GETTEXTEX_ *)wp, (void *)lp);
    case EM_GETTEXTLENGTHEX_: return get_text_length_ex(e, (const GETTEXTLENGTHEX_ *)wp);
    case EM_STREAMIN_: return stream_in(e, wp, (EDITSTREAM_ *)lp);
    case EM_STREAMOUT_: return stream_out(e, wp, (EDITSTREAM_ *)lp);
    case EM_GETCHARFORMAT_: return get_char_format(e, wp, (void *)lp);
    case EM_SETCHARFORMAT_: return set_char_format(e, wp, (const void *)lp);
    case EM_GETPARAFORMAT_: return get_para_format(e, (PARAFORMAT2_ *)lp);
    case EM_SETPARAFORMAT_: return set_para_format(e, (const PARAFORMAT2_ *)lp);
    case EM_SETFONTSIZE_: {
        if (!(e->text_mode & TM_RICHTEXT)) return FALSE;
        int64_t delta = (int)(INT_PTR)wp;
        auto step_pt = [](int64_t pt, int64_t d) -> int {
            if (d == 0) return (int)std::clamp<int64_t>(pt, 1, 1638);
            int64_t t = pt + d;
            if (d > 0) {
                if (t <= 12) {}
                else if (t <= 28) t = (t + 1) & ~1ll;
                else if (t <= 36) t = 36;
                else if (t <= 48) t = 48;
                else if (t <= 72) t = 72;
                else if (t < 80) t = 80;
                else t = ((t + 9) / 10) * 10;
            } else {
                if (t < 1) t = 1;
                else if (t <= 12) {}
                else if (t <= 28) t = t & ~1ll;
                else if (t < 36) t = 28;
                else if (t < 48) t = 36;
                else if (t < 72) t = 48;
                else if (t < 80) t = 72;
                else t = (t / 10) * 10;
            }
            return (int)std::clamp<int64_t>(t, 1, 1638);
        };
        int lo = sel_lo(e), hi = std::min(sel_hi(e), len(e));
        if (lo < hi) {
            std::vector<re_ole_item> dead;
            push_undo_range(e, lo, hi, hi - lo, false, &dead);
            for (int i = lo; i < hi; i++) {
                CF c = e->d.char_cf(i);
                c.height = step_pt(c.height / 20, delta) * 20;
                e->d.cf[(size_t)i] = e->d.cf_index(c);
            }
            re_ole_release_items(dead);
        } else {
            e->ins_cf.height = step_pt(e->ins_cf.height / 20, delta) * 20;
        }
        doc_changed(e, false);
        return TRUE;
    }
    case EM_SETBKGNDCOLOR_: {
        COLORREF old = e->sys_bk ? syscolor(COLOR_WINDOW) : e->bk;
        e->sys_bk = wp != 0;
        if (!wp) e->bk = (COLORREF)lp;
        invalidate(h);
        return old;
    }
    case EM_SETEVENTMASK_: { DWORD old = e->event_mask; e->event_mask = (DWORD)lp; return old; }
    case EM_GETEVENTMASK_: return e->event_mask;
    case EM_AUTOURLDETECT_: {
        if (wp > 1 && !(e->version >= 4 && wp <= 0x1F)) return E_INVALIDARG_;
        e->auto_url = wp != 0;
        if (e->auto_url) auto_detect(e);
        else {
            /* the detected links go */
            doc &d = e->d;
            for (size_t i = 0; i < d.cf.size(); i++) { CF c = d.cfs[d.cf[i]]; if ((c.effects & CFE_LINK) && !c.url) { c.effects &= ~(DWORD)CFE_LINK; d.cf[i] = d.cf_index(c); } }
        }
        doc_changed(e, false);
        return 0;
    }
    case EM_GETAUTOURLDETECT_: return e->auto_url;
    case EM_SETREADONLY_: {
        DWORD st = style_of(h);
        if (wp) e->options |= ES_READONLY; else e->options &= ~(DWORD)ES_READONLY;
        set_long(h, -16, (LONG)(wp ? st | ES_READONLY : st & ~ES_READONLY));
        invalidate(h);
        return TRUE;
    }
    case EM_SETOPTIONS_: {
        DWORD st = style_of(h), opts = e->options;
        bool had_selbar = (opts & ES_SELECTIONBAR) != 0;
        switch (wp) {
        case 1: opts = (DWORD)lp; break;   /* ECOOP_SET */
        case 2: opts |= (DWORD)lp; break;   /* ECOOP_OR */
        case 3: opts &= (DWORD)lp; break;   /* ECOOP_AND */
        case 4: opts ^= (DWORD)lp; break;   /* ECOOP_XOR */
        default: return 0;
        }
        e->options = opts & (ECO_STYLES | ECO_AUTOWORDSELECTION);
        bool has_selbar = (e->options & ES_SELECTIONBAR) != 0;
        if (e->use_user_rect && had_selbar != has_selbar)
            e->user_rect.left += has_selbar ? SEL_BAR_WIDTH : -SEL_BAR_WIDTH;
        set_long(h, -16, (LONG)((st & ~ECO_STYLES) | (opts & ECO_STYLES)));
        relayout(e);
        invalidate(h);
        return e->options;
    }
    case EM_GETOPTIONS_: return e->options;
    case EM_LIMITTEXT_: case EM_EXLIMITTEXT_: {
        long v = m == EM_LIMITTEXT_ ? (long)(int)wp : (long)(int)lp;
        e->limit = v == 0 ? 65536 : v;
        return 0;
    }
    case EM_GETLIMITTEXT_: return e->limit;
    case EM_GETMODIFY_: return e->modified ? -1 : 0;
    case EM_SETMODIFY_: e->modified = wp != 0; return 0;
    case EM_GETLINECOUNT_: ensure_layout(e); return (LRESULT)e->lines.size();
    case EM_LINEINDEX_: return line_index(e, (int)(INT_PTR)wp);
    case EM_LINELENGTH_: return line_length(e, (int)(INT_PTR)wp);
    case EM_LINEFROMCHAR_: case EM_EXLINEFROMCHAR_: {
        int p = (int)(m == EM_LINEFROMCHAR_ ? (INT_PTR)wp : (INT_PTR)lp);
        if (p == -1) p = std::min(e->caret, len(e));
        if (p < 0) p = 0;
        return line_of(e, std::min(p, len(e)));
    }
    case EM_GETLINE_: {
        ensure_layout(e);
        int l = (int)wp;
        WORD cap = 0;
        if (!lp || !tt_mem_writable((void *)lp, sizeof(WORD)) || !tt_probe_peek_copy(&cap, (const void *)lp, sizeof(cap))) return 0;
        auto write_empty_nul = [&]() {
            if (unicode_window(h)) { WCHAR nul = 0; (void)tt_probe_poke_copy((void *)lp, &nul, sizeof nul); }
            else { char nul = 0; (void)tt_probe_poke_copy((void *)lp, &nul, 1); }
        };
        if (l < 0 || l >= (int)e->lines.size()) { if (cap) write_empty_nul(); return 0; }
        const line &L = e->lines[(size_t)l];
        std::u16string s = range_text(e, L.start, L.end, false, false);
        if (L.end >= len(e) && (int)l == (int)e->lines.size() - 1 && multiline(h)) {
            if (e->version == 1) s.append(u"\r\n"); else s.push_back(u'\r');
        }
        if (!cap) { write_empty_nul(); return 0; }
#if defined(__x86_64__)
        /* Win11 26100 x64 riched32 returns 0 for cap==1, whereas SysWOW64 i386 copies 1 char. */
        if (e->version == 1 && cap == 1) { write_empty_nul(); return 0; }
#endif
        if (unicode_window(h)) {
            size_t k = std::min<size_t>(s.size(), (size_t)cap);
            size_t need = (k + (k < (size_t)cap ? 1u : 0u)) * 2u;
            if (need && !tt_mem_writable((void *)lp, need)) return 0;
            if (k && !tt_probe_poke_copy((void *)lp, s.data(), k * 2u)) return 0;
            if (k < (size_t)cap) { WCHAR nul = 0; if (!tt_probe_poke_copy((WCHAR *)lp + k, &nul, sizeof nul)) return 0; }
            return (LRESULT)k;
        }
        std::string a = cp_encode(0, s);
        size_t k = std::min<size_t>(a.size(), (size_t)cap);
        size_t need = k + (k < (size_t)cap ? 1u : 0u);
        if (need && !tt_mem_writable((void *)lp, need)) return 0;
        if (k && !tt_probe_poke_copy((void *)lp, a.data(), k)) return 0;
        if (k < (size_t)cap) { char nul = 0; if (!tt_probe_poke_copy((char *)lp + k, &nul, 1)) return 0; }
        return (LRESULT)k;
    }
    case EM_GETFIRSTVISIBLELINE_: return multiline(h) ? first_visible(e) : 0;
    case EM_LINESCROLL_: {
        if (!multiline(h)) return FALSE;
        ensure_layout(e);
        int dy = (int)(INT_PTR)lp;
        int fv = first_visible(e);
        int target = fv + dy;
        if (dy < 0 && !e->lines.empty() && e->lines[(size_t)fv].y < e->yscroll) target++;
        target = std::max(0, std::min(target, (int)e->lines.size() - 1));
        set_yscroll(e, e->lines[(size_t)target].y, false);
        if (wp) set_xscroll(e, e->xscroll + (int)(INT_PTR)wp * 8, false);
        caret_update(e);
        return TRUE;
    }
    case EM_SCROLL_: {
        if (!multiline(h)) return 0;
        ensure_layout(e);
        RECT fr = format_rect(e);
        int page = fr.bottom - fr.top;
        int fv = first_visible(e);
        int target;
        switch (wp) {
        case SB_LINEUP: target = fv - 1; break;
        case SB_LINEDOWN: target = fv + 1; break;
        case SB_PAGEUP: { int y = e->lines[(size_t)fv].y - page; target = fv; while (target > 0 && e->lines[(size_t)target - 1].y >= y) target--; if (target == fv && fv > 0) target = fv - 1; break; }
        case SB_PAGEDOWN: { int y = e->lines[(size_t)fv].y + page; target = fv; while (target + 1 < (int)e->lines.size() && e->lines[(size_t)target + 1].y + e->lines[(size_t)target + 1].h <= y) target++; if (target == fv) target = fv + 1; break; }
        default: return 0;
        }
        target = std::max(0, std::min(target, (int)e->lines.size() - 1));
        int old = e->yscroll;
        set_yscroll(e, e->lines[(size_t)target].y, false, true);
        caret_update(e);
        int moved = first_visible(e) - fv;
        if (e->yscroll == old) moved = 0;
        return (LRESULT)(DWORD)UI_MAKELONG((WORD)(short)moved, 1);
    }
    case EM_SCROLLCARET_: e->scroll_caret_pending = 0; ensure_layout(e); scroll_to(e, std::min(e->caret, len(e))); caret_update(e); return 0;
    case EM_GETSCROLLPOS_: { ensure_layout(e); POINT pt = { e->xscroll, e->yscroll }; if (lp) (void)re_poke((POINT *)lp, pt); return 1; }
    case EM_SETSCROLLPOS_: { POINT pt{}; if (re_peek((const POINT *)lp, &pt)) { e->scroll_caret_pending = 0; ensure_layout(e); set_xscroll(e, pt.x, false); set_yscroll(e, pt.y, false); caret_update(e); } return 1; }
    case EM_GETTHUMB_: ensure_layout(e); return e->yscroll;
    case EM_POSFROMCHAR_: {
        /* 2.0: wParam the character, returns MAKELONG(x, y); 1.0 (and 3.0+): wParam a POINTL *, lParam the character */
        bool ptr = wp >= 0x10000 && tt_mem_readable((void *)wp, sizeof(POINT));
        int p = ptr ? (int)lp : (int)wp;
        if (p < 0) p = 0;
        POINT pt = pos_of(e, std::min(p, len(e)));
        if (p > len(e)) { pt = pos_of(e, len(e)); }
        if (ptr) { (void)re_poke((POINT *)wp, pt); return 0; }
        return (LRESULT)(DWORD)UI_MAKELONG((WORD)(short)pt.x, (WORD)(short)pt.y);
    }
    case EM_CHARFROMPOS_: {
        POINT pt{};
        if (!re_peek((const POINT *)lp, &pt)) return -1;
        return char_from(e, pt);
    }
    case EM_GETRECT_: { RECT fr = format_rect(e); if (lp) (void)re_poke((RECT *)lp, fr); return 0; }
    case EM_SETRECT_: case EM_SETRECTNP_: {
        const RECT *r = (const RECT *)lp;
        RECT nr{};
        if (r && !re_peek(r, &nr)) return 0;
        if (!r) { e->use_user_rect = false; }
        else {
            if (wp == 0) {
                RECT cl = {};
                client_rect(h, &cl);
                nr.left = std::max<LONG>(0, nr.left);
                nr.top = std::max<LONG>(0, nr.top);
                nr.right = std::min<LONG>(cl.right, nr.right);
                nr.bottom = std::min<LONG>(cl.bottom, nr.bottom);
                if (exstyle_of(h) & 0x200 /* WS_EX_CLIENTEDGE */) {
                    nr.top -= 1;
                    nr.left -= 1;
                    nr.right += 1;
                }
            }
            e->user_rect = nr; e->use_user_rect = true;
        }
        relayout(e);
        if (m == EM_SETRECT_) invalidate(h);
        return 0;
    }
    case EM_SETMARGINS_: {
        if (wp & 1) e->lmargin = (short)UI_LOWORD(lp) == -1 ? 0 : UI_LOWORD(lp);   /* EC_LEFTMARGIN; EC_USEFONTINFO: none */
        if (wp & 2) e->rmargin = (short)UI_HIWORD(lp) == -1 ? 0 : UI_HIWORD(lp);
        relayout(e); invalidate(h);
        return 0;
    }
    case EM_GETMARGINS_: return UI_MAKELONG(e->lmargin, e->rmargin);
    case EM_SETTARGETDEVICE_: {
        e->target_set = true;
        e->no_wrap_device = !wp && lp == 1;
        relayout(e); invalidate(h);
        return TRUE;
    }
    case EM_SETZOOM_: {
        int num = (int)wp, den = (int)lp;
        if (num == 0 && den == 0) { e->zoom_num = e->zoom_den = 0; }
        else {
            if (num <= 0 || den <= 0) return FALSE;
            if ((int64_t)num * 64 <= den || num >= (int64_t)den * 64) return FALSE;
            e->zoom_num = num; e->zoom_den = den;
        }
        free_fonts(e); relayout(e); invalidate(h);
        return TRUE;
    }
    case EM_GETZOOM_: {
        if (wp) (void)re_poke((int *)wp, e->zoom_num);
        if (lp) (void)re_poke((int *)lp, e->zoom_den);
        return TRUE;
    }
    case EM_FINDTEXT_: case EM_FINDTEXTW_: case EM_FINDTEXTEX_: case EM_FINDTEXTEXW_: {
        FINDTEXTEX_ *ft = (FINDTEXTEX_ *)lp;
        bool ex = m == EM_FINDTEXTEX_ || m == EM_FINDTEXTEXW_;
        FINDTEXTEX_ snap{};
        size_t fsz = ex ? sizeof snap : offsetof(FINDTEXTEX_, found);
        if (!ft || (ex ? !tt_mem_writable(ft, sizeof *ft) : !tt_mem_readable(ft, fsz)) ||
            !tt_probe_peek_copy(&snap, ft, fsz) || !snap.text) return -1;
        bool w = m == EM_FINDTEXTW_ || m == EM_FINDTEXTEXW_ || unicode_window(h);
        std::u16string pat;
        if (w) {
            if (!tt_peek_guest_wstr((const WCHAR *)snap.text, pat)) return -1;
        } else {
            std::string raw;
            if (!tt_peek_guest_astr((const char *)snap.text, raw)) return -1;
            pat = cp_decode(0, raw.data(), raw.size());
        }
        int n = len(e);
        bool down = (wp & 1 /* FR_DOWN */) != 0, whole = (wp & 2) != 0, mcase = (wp & 4) != 0;
        int from = snap.chrg.cpMin, to = snap.chrg.cpMax;
        if (ex) { CHARRANGE_ nf = { -1, -1 }; (void)re_poke(&ft->found, nf); }
        if (pat.empty() || from < 0) return -1;
        if (from > n) from = n;
        if (to < 0 || to > n) to = n;
        if (e->version == 1) down = true;
        auto eq = [&](char16_t a, char16_t b) { return mcase ? a == b : tt_downcase16_hot(a) == tt_downcase16_hot(b); };
        auto match_at = [&](int p) {
            if (p < 0 || p + (int)pat.size() > n) return false;
            for (size_t k = 0; k < pat.size(); k++) if (!eq(e->d.text[(size_t)p + k], pat[k])) return false;
            if (whole) {
                if (p > 0 && is_word_char(e->d.text[(size_t)p - 1]) && is_word_char(pat[0])) return false;
                int q = p + (int)pat.size();
                if (q < n && is_word_char(e->d.text[(size_t)q]) && is_word_char(pat.back())) return false;
            }
            return true;
        };
        int found = -1;
        if (down) { for (int p = from; p + (int)pat.size() <= to; p++) if (match_at(p)) { found = p; break; } }
        else {
            /* upwards: cpMin is the start; cpMax is the lower bound when in [0, cpMin], otherwise 0 */
            int hib = std::min(from, n);
            int lowb = (snap.chrg.cpMax >= 0 && snap.chrg.cpMax <= hib) ? snap.chrg.cpMax : 0;
            for (int p = hib - (int)pat.size(); p >= lowb; p--) if (match_at(p)) { found = p; break; }
        }
        if (found >= 0 && ex) { CHARRANGE_ rf = { found, found + (int)pat.size() }; (void)re_poke(&ft->found, rf); }
        return found;
    }
    case EM_FINDWORDBREAK_: {
        int n = len(e);
        int p = std::max(0, std::min((int)lp, n));
        switch (wp) {
        case 0: return word_start(e, p);   /* WB_LEFT */
        case 1: {                          /* WB_RIGHT: next line-break point (after ws or break-after punct) */
            if (p >= n) return n;
            auto is_ws = [](char16_t ch) { return ch == u' ' || ch == u'\t' || ch == 0xF020; };
            auto is_break_after = [](char16_t ch) {
                return ch == u']' || ch == u')' || ch == u'}' || ch == u'-' || ch == u'/' ||
                       ch == u'?' || ch == u'!' || ch == u',' || ch == u'.' || ch == u';' || ch == u':';
            };
            if (is_ws(e->d.text[(size_t)p])) {
                while (p < n && is_ws(e->d.text[(size_t)p])) p++;
                return p;
            }
            while (p < n) {
                char16_t ch = e->d.text[(size_t)p];
                if (ch == u'\r' || ch == u'\n') return p;
                if (is_ws(ch)) { while (p < n && is_ws(e->d.text[(size_t)p])) p++; return p; }
                if (is_break_after(ch)) return p + 1;
                p++;
            }
            return n;
        }
        case 2: {
            if (p >= n) return 0;
            char16_t ch = e->d.text[(size_t)p];
            return (ch == ' ' || ch == '\t' || ch == 0xF020) ? 1 : 0;   /* WB_ISDELIMITER */
        }
        case 3: return p < n ? ((tt_ctype1(e->d.text[(size_t)p]) & 8 /* C1_SPACE */) ? 0x10 /* WBF_ISWHITE */ : 0) : 0;   /* WB_CLASSIFY */
        case 4: return word_left(e, p);    /* WB_MOVEWORDLEFT */
        case 5: return ((int)lp > n) ? (n + 1) : word_right(e, p);   /* WB_MOVEWORDRIGHT */
        case 6: return word_start(e, p);   /* WB_LEFTBREAK */
        case 7: return word_end(e, p);     /* WB_RIGHTBREAK */
        }
        return 0;
    }
    case EM_SETWORDBREAKPROC_: case EM_SETWORDBREAKPROCEX_: { void *old = e->wordbreak; e->wordbreak = (void *)lp; return (LRESULT)old; }
    case EM_GETWORDBREAKPROC_: case EM_GETWORDBREAKPROCEX_: return (LRESULT)e->wordbreak;
    case EM_SETTEXTMODE_: {
        /* only while the control is empty; plain/rich and the undo modes */
        int mode = (int)wp, nm = e->text_mode;
        if (len(e)) return E_UNEXPECTED_;
        for (int pair : { TM_PLAINTEXT | TM_RICHTEXT, TM_SINGLELEVELUNDO | TM_MULTILEVELUNDO, TM_SINGLECODEPAGE | TM_MULTICODEPAGE })
            if ((mode & pair) == pair) return E_INVALIDARG_;
        if (mode & TM_PLAINTEXT) nm = (nm & ~TM_RICHTEXT) | TM_PLAINTEXT;
        if (mode & TM_RICHTEXT) nm = (nm & ~TM_PLAINTEXT) | TM_RICHTEXT;
        if (mode & TM_SINGLELEVELUNDO) nm = (nm & ~TM_MULTILEVELUNDO) | TM_SINGLELEVELUNDO;
        if (mode & TM_MULTILEVELUNDO) nm = (nm & ~TM_SINGLELEVELUNDO) | TM_MULTILEVELUNDO;
        if (mode & TM_SINGLECODEPAGE) nm = (nm & ~TM_MULTICODEPAGE) | TM_SINGLECODEPAGE;
        if (mode & TM_MULTICODEPAGE) nm = (nm & ~TM_SINGLECODEPAGE) | TM_MULTICODEPAGE;
        e->text_mode = nm;
        if (nm & TM_SINGLELEVELUNDO) e->undo_limit = 1;
        return 0;
    }
    case EM_GETTEXTMODE_: return e->text_mode;
    case EM_CANPASTE_: return !readonly(e) && can_paste();
    case EM_PASTESPECIAL_: paste(e, (UINT)wp); return 0;
    case EM_REQUESTRESIZE_: request_resize(e); return 0;
    case EM_SHOWSCROLLBAR_: {
        UI("user32", ShowScrollBar, BOOL (WINAPI *)(HWND, int, BOOL));
        if (wp == 1) e->want_vscroll = lp != 0; else if (wp == 0) e->want_hscroll = lp != 0;
        ShowScrollBar_(h, (int)wp, lp != 0);
        relayout(e);
        return 0;
    }
    case EM_GETOLEINTERFACE_: return lp ? re_get_ole_interface(e, (void **)lp) : 0;
    case EM_SETOLECALLBACK_: return re_ole_set_callback(e, (void *)lp);
    case EM_SETPALETTE_: return 0;
    case EM_SETLANGOPTIONS_: return 1;
    case EM_GETLANGOPTIONS_: return 0;
    case EM_GETIMECOMPMODE_: return 0;
    case EM_SETBIDIOPTIONS_: return 0;
    case EM_GETBIDIOPTIONS_: return 0;
    case EM_SETTYPOGRAPHYOPTIONS_: return TRUE;
    case EM_GETTYPOGRAPHYOPTIONS_: return 0;
    case EM_SETEDITSTYLE_: return 0;
    case EM_GETEDITSTYLE_: return 0;
    case EM_SETWORDWRAPMODE_: case EM_GETWORDWRAPMODE_: return 0;
    case EM_SETPUNCTUATION_: case EM_GETPUNCTUATION_: return 0;
    case EM_FMTLINES_: return wp != 0;
    case EM_SETTABSTOPS_: return FALSE;   /* not a rich edit message */
    case EM_SETPASSWORDCHAR_: e->password_char = (WCHAR)wp; invalidate(h); return 0;
    case EM_GETPASSWORDCHAR_: return (LRESULT)e->password_char;
    case EM_FORMATRANGE_: {
        if (!lp) {
            e->has_band = false;
            e->band_hdc = nullptr;
            e->band_hdc_target = nullptr;
            return len(e);
        }
        struct FORMATRANGE_ { HDC hdc, hdcTarget; RECT rc, rcPage; CHARRANGE_ chrg; };
        FORMATRANGE_ *fr = (FORMATRANGE_ *)lp;
        FORMATRANGE_ snap{};
        if (!fr || !tt_mem_writable(fr, sizeof *fr) || !re_peek(fr, &snap)) return 0;
        HDC tdc = snap.hdcTarget ? snap.hdcTarget : snap.hdc;
        UI("gdi32", GetDeviceCaps, int (WINAPI *)(HDC, int));
        UI("gdi32", GetTextExtentPoint32W, BOOL (WINAPI *)(HDC, const WCHAR *, int, SIZE *));
        UI("gdi32", GetTextExtentExPointW, BOOL (WINAPI *)(HDC, LPCWSTR, int, int, int *, int *, SIZE *));
        int dpix = tdc ? GetDeviceCaps_(tdc, 88 /* LOGPIXELSX */) : e->dpi;
        int dpiy = tdc ? GetDeviceCaps_(tdc, 90 /* LOGPIXELSY */) : e->dpi;
        if (dpix <= 0) dpix = 96;
        if (dpiy <= 0) dpiy = 96;
        int tpp_x = std::max(1, 1440 / dpix);
        int tpp_y = std::max(1, 1440 / dpiy);
        int raw_w = (int)std::clamp<int64_t>(((int64_t)snap.rc.right - (int64_t)snap.rc.left) / tpp_x, 1, 0x3FFFFFFF);
        int avail_w = std::max(1, raw_w - (2 + e->lmargin + e->rmargin));
        int avail_h = (int)std::clamp<int64_t>(((int64_t)snap.rc.bottom - (int64_t)snap.rc.top) / tpp_y, 0, 0x3FFFFFFF);
        int n = len(e);
        int start = std::max(0, (int)snap.chrg.cpMin);
        int end = (snap.chrg.cpMax < 0 || snap.chrg.cpMax > n) ? n : (int)snap.chrg.cpMax;
        if (start > end) { (void)re_poke(&fr->rc.bottom, snap.rc.top); return start; }
        window_dc wdc(e->hwnd, false);
        HDC mdc = tdc ? tdc : wdc.dc;
        int line_h = 16;
        if (mdc) {
            SIZE sz = {};
            WCHAR sample = u'A';
            if (GetTextExtentPoint32W_(mdc, &sample, 1, &sz) && sz.cy > 0) line_h = (int)sz.cy;
        }
        int cp = start;
        int64_t used_h = 0;
        while (cp < end) {
            if (used_h > 0 && used_h + line_h > avail_h) break;
            int ls = cp, seg_end = ls;
            while (seg_end < end && e->d.text[(size_t)seg_end] != u'\r' && e->d.text[(size_t)seg_end] != 0x0B)
                seg_end++;
            int seg_len = seg_end - ls;
            if (seg_len == 0) {
                cp = ls + 1;
            } else {
                int fit = 0;
                bool measured = false;
                if (mdc) {
                    int chunk = std::min(seg_len, std::max(64, avail_w / 2));
                    SIZE sz = {};
                    while (true) {
                        int cfit = 0;
                        if (!GetTextExtentExPointW_(mdc, (LPCWSTR)(e->d.text.data() + ls), chunk, avail_w, &cfit, nullptr, &sz))
                            break;
                        fit = cfit;
                        measured = true;
                        if (fit < chunk || chunk == seg_len) break;
                        chunk = chunk > seg_len / 2 ? seg_len : chunk * 2;
                    }
                }
                if (!measured)
                    fit = avail_w >= 8 ? (int)std::min<int64_t>(seg_len, (int64_t)avail_w / 8) : 1;
                if (fit <= 0) {
                    cp = ls + 1;
                } else if (fit >= seg_len) {
                    cp = seg_end;
                    if (cp < end) cp++;
                } else {
                    int last_break = -1;
                    for (int k = ls + fit - 1; k >= ls; k--) {
                        char16_t ch = e->d.text[(size_t)k];
                        if (ch == u' ' || ch == u'\t') { last_break = k + 1; break; }
                    }
                    cp = (last_break > ls) ? last_break : (ls + fit);
                }
            }
            used_h += line_h;
            if (used_h + line_h > avail_h) break;
        }
        if (used_h == 0 && start == end) used_h = line_h;
        int64_t bottom64 = (int64_t)snap.rc.top + used_h * (int64_t)tpp_y;
        snap.rc.bottom = (LONG)std::clamp<int64_t>(bottom64, (int64_t)INT32_MIN, (int64_t)INT32_MAX);
        if (!re_poke(&fr->rc.bottom, snap.rc.bottom)) return 0;
        e->has_band = (snap.hdc != nullptr);
        e->band_hdc = snap.hdc;
        e->band_hdc_target = snap.hdcTarget;
        e->band_rc = snap.rc;
        e->band_cp_start = start;
        if (wp != 0 && snap.hdc) {
            RECT saved_ur = e->user_rect;
            bool saved_use = e->use_user_rect;
            int saved_xs = e->xscroll, saved_ys = e->yscroll;
            bool saved_wl = e->windowless;
            RECT px = {
                (LONG)((int64_t)snap.rc.left * dpix / 1440),
                (LONG)((int64_t)snap.rc.top * dpiy / 1440),
                (LONG)((int64_t)snap.rc.right * dpix / 1440),
                (LONG)((int64_t)snap.rc.bottom * dpiy / 1440)
            };
            e->user_rect = px;
            e->use_user_rect = true;
            e->windowless = true;
            e->xscroll = 0; e->yscroll = 0;
            e->dirty = true;
            ensure_layout(e);
            if (start > 0 && !e->lines.empty()) {
                int li = line_of(e, std::min(start, len(e)));
                if (li >= 0 && (size_t)li < e->lines.size()) e->yscroll = e->lines[(size_t)li].y;
            }
            paint(e, snap.hdc);
            e->user_rect = saved_ur;
            e->use_user_rect = saved_use;
            e->windowless = saved_wl;
            e->xscroll = saved_xs; e->yscroll = saved_ys;
            e->dirty = true;
        }
        if (cp >= n && (snap.chrg.cpMax < 0 || snap.chrg.cpMax > n)) return n + 1;
        return cp;
    }
    case EM_DISPLAYBAND_: {
        if (!lp) return 1;
        RECT band_twips{};
        if (!tt_mem_readable((const void *)lp, sizeof(RECT)) || !tt_probe_peek_copy(&band_twips, (const void *)lp, sizeof(RECT))) return 0;
        if (!e->has_band || !e->band_hdc) return 1;
        HDC dc = e->band_hdc;
        HDC tdc = e->band_hdc_target ? e->band_hdc_target : dc;
        UI("gdi32", GetDeviceCaps, int (WINAPI *)(HDC, int));
        UI("gdi32", SaveDC, int (WINAPI *)(HDC));
        UI("gdi32", RestoreDC, BOOL (WINAPI *)(HDC, int));
        UI("gdi32", IntersectClipRect, int (WINAPI *)(HDC, int, int, int, int));
        int dpix = tdc ? GetDeviceCaps_(tdc, 88 /* LOGPIXELSX */) : e->dpi;
        int dpiy = tdc ? GetDeviceCaps_(tdc, 90 /* LOGPIXELSY */) : e->dpi;
        if (dpix <= 0) dpix = 96;
        if (dpiy <= 0) dpiy = 96;
        RECT page_px = {
            (LONG)((int64_t)e->band_rc.left * dpix / 1440),
            (LONG)((int64_t)e->band_rc.top * dpiy / 1440),
            (LONG)((int64_t)e->band_rc.right * dpix / 1440),
            (LONG)((int64_t)e->band_rc.bottom * dpiy / 1440)
        };
        RECT clip_px = {
            (LONG)((int64_t)band_twips.left * dpix / 1440),
            (LONG)((int64_t)band_twips.top * dpiy / 1440),
            (LONG)((int64_t)band_twips.right * dpix / 1440),
            (LONG)((int64_t)band_twips.bottom * dpiy / 1440)
        };
        if (page_px.right <= page_px.left) page_px.right = std::max(page_px.left + 1, clip_px.right);
        if (page_px.bottom <= page_px.top) page_px.bottom = std::max(page_px.top + 1, clip_px.bottom);
        int saved = SaveDC_(dc);
        IntersectClipRect_(dc, clip_px.left, clip_px.top, clip_px.right, clip_px.bottom);
        RECT saved_ur = e->user_rect;
        bool saved_use = e->use_user_rect;
        bool saved_wl = e->windowless;
        int saved_xs = e->xscroll, saved_ys = e->yscroll;
        e->user_rect = page_px;
        e->use_user_rect = true;
        e->windowless = true;
        e->xscroll = 0; e->yscroll = 0;
        e->dirty = true;
        ensure_layout(e);
        if (e->band_cp_start > 0 && !e->lines.empty()) {
            int li = line_of(e, std::min(e->band_cp_start, len(e)));
            if (li >= 0 && (size_t)li < e->lines.size()) e->yscroll = e->lines[(size_t)li].y;
        }
        paint(e, dc);
        e->user_rect = saved_ur;
        e->use_user_rect = saved_use;
        e->windowless = saved_wl;
        e->xscroll = saved_xs; e->yscroll = saved_ys;
        e->dirty = true;
        if (saved) RestoreDC_(dc, saved);
        return 1;
    }
    }
    return defproc(h, m, wp, lp);
}
LRESULT WINAPI re20_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return re_proc_impl(h, m, wp, lp, 2); }
LRESULT WINAPI re50_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return re_proc_impl(h, m, wp, lp, 4); }
LRESULT WINAPI re10_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return re_proc_impl(h, m, wp, lp, 1); }

/* each RichEdit class procedure in the image of the DLL that registers it */
TT_IMAGE_PROCS("riched20", wndproc_re20, (void *)re20_proc)
TT_IMAGE_PROCS("msftedit", wndproc_re50, (void *)re50_proc)
TT_IMAGE_PROCS("riched32", wndproc_re10, (void *)re10_proc)
void register_one(const char *name, wndproc_t proc, bool unicode)
{
    struct WNDCLASSW_ { UINT style; wndproc_t proc; int cbClsExtra, cbWndExtra; HINSTANCE inst; HANDLE icon, cursor, brush; const void *menu, *name; };
    UI("user32", RegisterClassW, WORD (WINAPI *)(const WNDCLASSW_ *));
    UI("user32", RegisterClassA, WORD (WINAPI *)(const WNDCLASSW_ *));
    UI("user32", LoadCursorW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *));
    WNDCLASSW_ wc = {};
    wc.style = 0x4008 | 0x3;   /* CS_GLOBALCLASS | CS_DBLCLKS | CS_HREDRAW | CS_VREDRAW */
    wc.proc = proc;
    wc.cbWndExtra = sizeof(void *);
    wc.cursor = LoadCursorW_(nullptr, (const WCHAR *)(ULONG_PTR)32513 /* IDC_IBEAM */);
    if (unicode) {
        WCHAR *w = tt_u2w(name, -1);
        if (w) {
            wc.name = w;
            RegisterClassW_(&wc);
            free(w);
        }
    } else {
        wc.name = name;
        RegisterClassA_(&wc);
    }
}
void unregister_one(const char *name, bool unicode)
{
    UI("user32", UnregisterClassW, BOOL (WINAPI *)(const WCHAR *, HINSTANCE));
    UI("user32", UnregisterClassA, BOOL (WINAPI *)(const char *, HINSTANCE));
    if (unicode) {
        WCHAR *w = tt_u2w(name, -1);
        if (w) { UnregisterClassW_(w, nullptr); free(w); }
    } else {
        UnregisterClassA_(name, nullptr);
    }
}

void set_scroll_dirty(re *e, bool dirty)
{
    e->scroll_dirty = dirty;
    bool want = dirty && !e->windowless && e->hwnd != nullptr && e->redraw;
    if (want) {
        if (e->scroll_dirty_win) return;
        tt_window *w = tt_window_get(e->hwnd);
        if (!w) return;
        tt::ScopedLock lk(g_dirty_scroll_mu);
        if (!g_dirty_scroll_wins.count(w)) {
            if (!tt::try_hash_insert_probe(g_dirty_scroll_wins)) return;
            g_dirty_scroll_wins.insert(w);
            __atomic_add_fetch(&tt_richedit_dirty_scroll_count, 1u, __ATOMIC_RELEASE);
        }
        e->scroll_dirty_win = w;
    } else if (tt_window *w = e->scroll_dirty_win) {
        e->scroll_dirty_win = nullptr;
        tt::ScopedLock lk(g_dirty_scroll_mu);
        if (g_dirty_scroll_wins.erase(w))
            __atomic_sub_fetch(&tt_richedit_dirty_scroll_count, 1u, __ATOMIC_RELEASE);
    }
}
}   // namespace

uint32_t tt_richedit_dirty_scroll_count = 0;
void tt_richedit_window_destroyed(tt_window *w)
{
    if (!w) return;
    tt::ScopedLock lk(g_dirty_scroll_mu);
    if (g_dirty_scroll_wins.erase(w))
        __atomic_sub_fetch(&tt_richedit_dirty_scroll_count, 1u, __ATOMIC_RELEASE);
}
WINAPI __attribute__((noinline, cold)) void tt_richedit_flush_scroll_if_dirty(HWND h)
{
    if (!h) return;
    tt_window *w = tt_window_get(h);
    if (!w || !tt_thread_has_teb() || w->thread != tt_current()) return;
    {
        tt::ScopedLock lk(g_dirty_scroll_mu);
        if (!g_dirty_scroll_wins.count(w)) return;
    }
    DWORD saved_err = tt_get_last_error();
    tt::CtlRef<re> pin = tt::ctl_pin<re>(h);
    if (pin.alive() && (pin->dirty || pin->scroll_dirty) && !pin->in_relayout && pin->redraw)
        ensure_layout(pin.get());
    else if (pin.alive() && !pin->redraw)
        set_scroll_dirty(pin.get(), pin->scroll_dirty);
    else if (!pin.alive())
        tt_richedit_window_destroyed(w);
    tt_set_last_error(saved_err);
}

static pthread_mutex_t g_re_cls_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_re_done_20, g_re_done_32, g_re_done_50;

/* the loader calls this when riched20, riched32 or msftedit is loaded */
void tt_richedit_attach(const char *lname)
{
    if (!tt_thread_has_teb()) return;
    DWORD saved_err = tt_get_last_error();
    tt::ScopedLock lk(g_re_cls_mu);
    if (!strcmp(lname, "riched20") && !g_re_done_20) {
        register_one("RichEdit20W", re20_proc, true);
        register_one("RichEdit20A", re20_proc, false);
        g_re_done_20 = 1;
    } else if (!strcmp(lname, "msftedit") && !g_re_done_50) {
        register_one("RICHEDIT50W", re50_proc, true);
        g_re_done_50 = 1;
    } else if (!strcmp(lname, "riched32") && !g_re_done_32) {
        register_one("RichEdit", re10_proc, false);
        g_re_done_32 = 1;
    }
    tt_set_last_error(saved_err);
}

/* the loader calls this when riched20, riched32 or msftedit unloads (refcount -> 0) */
void tt_richedit_detach(const char *name)
{
    if (!tt_thread_has_teb()) return;
    DWORD saved_err = tt_get_last_error();
    tt::ScopedLock lk(g_re_cls_mu);
    if ((!strcmp(name, "riched20") || !strcmp(name, "riched20.dll")) && g_re_done_20) {
        g_re_done_20 = 0;
        unregister_one("RichEdit20W", true);
        unregister_one("RichEdit20A", false);
    } else if ((!strcmp(name, "msftedit") || !strcmp(name, "msftedit.dll")) && g_re_done_50) {
        g_re_done_50 = 0;
        unregister_one("RICHEDIT50W", true);
    } else if ((!strcmp(name, "riched32") || !strcmp(name, "riched32.dll")) && g_re_done_32) {
        g_re_done_32 = 0;
        unregister_one("RichEdit", false);
    }
    tt_set_last_error(saved_err);
}

/* RichEdit classes exist only while riched20/msftedit/riched32 is loaded (Win11 26100 sweep119). */
WNDPROC tt_richedit_class_proc(const WCHAR *, int *, UINT *)
{
    return nullptr;
}

/* exported IIDs (riched20 & msftedit ordinals 2,3,5,6,7) */
static const GUID exp_IID_IRichEditOle = { 0x00020d00, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID exp_IID_IRichEditOleCallback = { 0x00020d03, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID exp_IID_ITextServices = { 0x8d33f740, 0xcf58, 0x11ce, { 0xa8, 0x9d, 0x00, 0xaa, 0x00, 0x6c, 0xad, 0xc5 } };
static const GUID exp_IID_ITextHost = { 0x13e670f4, 0x1a5a, 0x11cf, { 0xab, 0xeb, 0x00, 0xaa, 0x00, 0xb6, 0x5e, 0xa1 } };
static const GUID exp_IID_ITextHost2 = { 0x13e670f5, 0x1a5a, 0x11cf, { 0xab, 0xeb, 0x00, 0xaa, 0x00, 0xb6, 0x5e, 0xa1 } };
static const GUID re_IID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

/* COM interface definitions outside anonymous namespace (GCC IPA guardrail) */
namespace tt_tom {

TT_GUID(IID_IDispatch,        0x00020400, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo,        0x00020401, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleWindow,       0x00000114, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleClientSite,   0x00000118, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleInPlaceSite,  0x00000119, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITextDocument,    0x8cc497c0, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);
TT_GUID(IID_ITextDocument2Old,0x01c25500, 0x4268, 0x11d1, 0x88, 0x3a, 0x3c, 0x8b, 0x00, 0xc1, 0x00, 0x00);
TT_GUID(IID_ITextSelection,   0x8cc497c1, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);
TT_GUID(IID_ITextRange,       0x8cc497c2, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);
TT_GUID(IID_ITextFont,        0x8cc497c3, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);
TT_GUID(IID_ITextPara,        0x8cc497c4, 0xa1df, 0x11ce, 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d);

struct REOBJECT_ {
    DWORD cbStruct;
    LONG cp;
    GUID clsid;
    void *poleobj;
    void *pstg;
    void *polesite;
    SIZE sizel;
    DWORD dvaspect;
    DWORD dwFlags;
    DWORD dwUser;
};
static_assert(sizeof(REOBJECT_) == (TT_64 ? 72 : 56));

struct TYPEATTR_ {
    GUID guid;
    DWORD lcid;
    DWORD dwReserved;
    LONG memidConstructor;
    LONG memidDestructor;
    WCHAR *lpstrSchema;
    ULONG cbSizeInstance;
    DWORD typekind;
    WORD cFuncs, cVars, cImplTypes, cbSizeVft, cbAlignment, wTypeFlags, wMajorVerNum, wMinorVerNum;
    BYTE tail[32];
};

struct ITypeInfo_;
struct IDispatch_;
struct ITextRange_;
static const GUID IID_ITextStoryRanges = { 0x8cc497c5, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };
static const GUID IID_IEnumVARIANT_re  = { 0x00020404, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ITypeComp_re     = { 0x00020403, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

struct ITypeComp_re : tt::IUnknown {
    virtual HRESULT WINAPI Bind(WCHAR *, ULONG, WORD, ITypeInfo_ **, int *, void *) = 0;
    virtual HRESULT WINAPI BindType(WCHAR *, ULONG, ITypeInfo_ **, ITypeComp_re **) = 0;
};

struct IEnumVARIANT_re : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, void *rgVar, ULONG *pCeltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_re **ppEnum) = 0;
};

struct ITypeInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeAttr(TYPEATTR_ **pp) = 0;
    virtual HRESULT WINAPI GetTypeComp(void **pp) = 0;
    virtual HRESULT WINAPI GetFuncDesc(UINT idx, void **pp) = 0;
    virtual HRESULT WINAPI GetVarDesc(UINT idx, void **pp) = 0;
    virtual HRESULT WINAPI GetNames(LONG memid, WCHAR **names, UINT max, UINT *cnt) = 0;
    virtual HRESULT WINAPI GetRefTypeOfImplType(UINT idx, DWORD *href) = 0;
    virtual HRESULT WINAPI GetImplTypeFlags(UINT idx, int *flags) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(WCHAR **names, UINT cnt, LONG *ids) = 0;
    virtual HRESULT WINAPI Invoke(void *inst, LONG memid, WORD flags, void *dp, void *res, void *ei, UINT *argerr) = 0;
    virtual HRESULT WINAPI GetDocumentation(LONG memid, WCHAR **name, WCHAR **doc, DWORD *ctx, WCHAR **help) = 0;
    virtual HRESULT WINAPI GetDllEntry(LONG memid, int kind, WCHAR **dll, WCHAR **name, WORD *ord) = 0;
    virtual HRESULT WINAPI GetRefTypeInfo(DWORD href, ITypeInfo_ **pp) = 0;
    virtual HRESULT WINAPI AddressOfMember(LONG memid, int kind, void **pp) = 0;
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &riid, void **pp) = 0;
    virtual HRESULT WINAPI GetMops(LONG memid, WCHAR **bstr) = 0;
    virtual HRESULT WINAPI GetContainingTypeLib(void **tl, UINT *idx) = 0;
    virtual void WINAPI ReleaseTypeAttr(TYPEATTR_ *p) = 0;
    virtual void WINAPI ReleaseFuncDesc(void *p) = 0;
    virtual void WINAPI ReleaseVarDesc(void *p) = 0;
};

struct IDispatch_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *pct) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT idx, DWORD lcid, ITypeInfo_ **pp) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID &riid, WCHAR **names, UINT cnt, DWORD lcid, LONG *ids) = 0;
    virtual HRESULT WINAPI Invoke(LONG memid, const GUID &riid, DWORD lcid, WORD flags, void *dp, void *res, void *ei, UINT *argerr) = 0;
};

struct IOleClientSite_ : tt::IUnknown {
    virtual HRESULT WINAPI SaveObject() = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD assign, DWORD which, void **ppmk) = 0;
    virtual HRESULT WINAPI GetContainer(void **pp) = 0;
    virtual HRESULT WINAPI ShowObject() = 0;
    virtual HRESULT WINAPI OnShowWindow(BOOL show) = 0;
    virtual HRESULT WINAPI RequestNewObjectLayout() = 0;
};

struct IOleWindow_ : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL enter) = 0;
};

struct IOleInPlaceSite_ : IOleWindow_ {
    virtual HRESULT WINAPI CanInPlaceActivate() = 0;
    virtual HRESULT WINAPI OnInPlaceActivate() = 0;
    virtual HRESULT WINAPI OnUIActivate() = 0;
    virtual HRESULT WINAPI GetWindowContext(void **frame, void **doc, RECT *pos, RECT *clip, void *info) = 0;
    virtual HRESULT WINAPI Scroll(SIZE ext) = 0;
    virtual HRESULT WINAPI OnUIDeactivate(BOOL undoable) = 0;
    virtual HRESULT WINAPI OnInPlaceDeactivate() = 0;
    virtual HRESULT WINAPI DiscardUndoState() = 0;
    virtual HRESULT WINAPI DeactivateAndUndo() = 0;
    virtual HRESULT WINAPI OnPosRectChange(const RECT *rc) = 0;
};

struct ITextFont_;
struct ITextPara_;
struct ITextRange_;
struct ITextSelection_;

struct ITextStoryRanges_ : IDispatch_ {
    virtual HRESULT WINAPI NewEnum(tt::IUnknown **ppunkEnum) = 0;
    virtual HRESULT WINAPI Item(LONG index, ITextRange_ **ppRange) = 0;
    virtual HRESULT WINAPI GetCount(LONG *pCount) = 0;
};

struct ITextDocument_ : IDispatch_ {
    virtual HRESULT WINAPI GetName(WCHAR **name) = 0;
    virtual HRESULT WINAPI GetSelection(ITextSelection_ **sel) = 0;
    virtual HRESULT WINAPI GetStoryCount(LONG *cnt) = 0;
    virtual HRESULT WINAPI GetStoryRanges(void **stories) = 0;
    virtual HRESULT WINAPI GetSaved(LONG *val) = 0;
    virtual HRESULT WINAPI SetSaved(LONG val) = 0;
    virtual HRESULT WINAPI GetDefaultTabStop(float *val) = 0;
    virtual HRESULT WINAPI SetDefaultTabStop(float val) = 0;
    virtual HRESULT WINAPI New() = 0;
    virtual HRESULT WINAPI Open(PROPVARIANT *var, LONG flags, LONG cp) = 0;
    virtual HRESULT WINAPI Save(PROPVARIANT *var, LONG flags, LONG cp) = 0;
    virtual HRESULT WINAPI Freeze(LONG *cnt) = 0;
    virtual HRESULT WINAPI Unfreeze(LONG *cnt) = 0;
    virtual HRESULT WINAPI BeginEditCollection() = 0;
    virtual HRESULT WINAPI EndEditCollection() = 0;
    virtual HRESULT WINAPI Undo(LONG cnt, LONG *prop) = 0;
    virtual HRESULT WINAPI Redo(LONG cnt, LONG *prop) = 0;
    virtual HRESULT WINAPI Range(LONG cp1, LONG cp2, ITextRange_ **range) = 0;
    virtual HRESULT WINAPI RangeFromPoint(LONG x, LONG y, ITextRange_ **range) = 0;
};

struct ITextDocument2Old_ : ITextDocument_ {
    virtual HRESULT WINAPI AttachMsgFilter(tt::IUnknown *filter) = 0;
    virtual HRESULT WINAPI SetEffectColor(LONG idx, DWORD cr) = 0;
    virtual HRESULT WINAPI GetEffectColor(LONG idx, DWORD *cr) = 0;
    virtual HRESULT WINAPI GetCaretType(LONG *type) = 0;
    virtual HRESULT WINAPI SetCaretType(LONG type) = 0;
    virtual HRESULT WINAPI GetImmContext(LONG *ctx) = 0;
    virtual HRESULT WINAPI ReleaseImmContext(LONG ctx) = 0;
    virtual HRESULT WINAPI GetPreferredFont(LONG cp, LONG codepage, LONG opt, LONG cur_cp, LONG cur_sz, WCHAR **bstr, LONG *pf, LONG *nsz) = 0;
    virtual HRESULT WINAPI GetNotificationMode(LONG *mode) = 0;
    virtual HRESULT WINAPI SetNotificationMode(LONG mode) = 0;
    virtual HRESULT WINAPI GetClientRect(LONG type, LONG *l, LONG *t, LONG *r, LONG *b) = 0;
    virtual HRESULT WINAPI GetSelectionEx(ITextSelection_ **sel) = 0;
    virtual HRESULT WINAPI GetWindow(LONG *hwnd) = 0;
    virtual HRESULT WINAPI GetFEFlags(LONG *flags) = 0;
    virtual HRESULT WINAPI UpdateWindow() = 0;
    virtual HRESULT WINAPI CheckTextLimit(LONG cch, LONG *exceed) = 0;
    virtual HRESULT WINAPI IMEInProgress(LONG mode) = 0;
    virtual HRESULT WINAPI SysBeep() = 0;
    virtual HRESULT WINAPI Update(LONG mode) = 0;
    virtual HRESULT WINAPI Notify(LONG notify) = 0;
};

struct ITextRange_ : IDispatch_ {
    virtual HRESULT WINAPI GetText(WCHAR **bstr) = 0;
    virtual HRESULT WINAPI SetText(WCHAR *bstr) = 0;
    virtual HRESULT WINAPI GetChar(LONG *ch) = 0;
    virtual HRESULT WINAPI SetChar(LONG ch) = 0;
    virtual HRESULT WINAPI GetDuplicate(ITextRange_ **r) = 0;
    virtual HRESULT WINAPI GetFormattedText(ITextRange_ **r) = 0;
    virtual HRESULT WINAPI SetFormattedText(ITextRange_ *r) = 0;
    virtual HRESULT WINAPI GetStart(LONG *cp) = 0;
    virtual HRESULT WINAPI SetStart(LONG cp) = 0;
    virtual HRESULT WINAPI GetEnd(LONG *cp) = 0;
    virtual HRESULT WINAPI SetEnd(LONG cp) = 0;
    virtual HRESULT WINAPI GetFont(ITextFont_ **f) = 0;
    virtual HRESULT WINAPI SetFont(ITextFont_ *f) = 0;
    virtual HRESULT WINAPI GetPara(ITextPara_ **p) = 0;
    virtual HRESULT WINAPI SetPara(ITextPara_ *p) = 0;
    virtual HRESULT WINAPI GetStoryLength(LONG *cch) = 0;
    virtual HRESULT WINAPI GetStoryType(LONG *val) = 0;
    virtual HRESULT WINAPI Collapse(LONG start) = 0;
    virtual HRESULT WINAPI Expand(LONG unit, LONG *delta) = 0;
    virtual HRESULT WINAPI GetIndex(LONG unit, LONG *idx) = 0;
    virtual HRESULT WINAPI SetIndex(LONG unit, LONG idx, LONG extend) = 0;
    virtual HRESULT WINAPI SetRange(LONG active, LONG other) = 0;
    virtual HRESULT WINAPI InRange(ITextRange_ *r, LONG *pb) = 0;
    virtual HRESULT WINAPI InStory(ITextRange_ *r, LONG *pb) = 0;
    virtual HRESULT WINAPI IsEqual(ITextRange_ *r, LONG *pb) = 0;
    virtual HRESULT WINAPI Select() = 0;
    virtual HRESULT WINAPI StartOf(LONG unit, LONG extend, LONG *delta) = 0;
    virtual HRESULT WINAPI EndOf(LONG unit, LONG extend, LONG *delta) = 0;
    virtual HRESULT WINAPI Move(LONG unit, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveStart(LONG unit, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveEnd(LONG unit, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveWhile(PROPVARIANT *cset, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveStartWhile(PROPVARIANT *cset, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveEndWhile(PROPVARIANT *cset, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveUntil(PROPVARIANT *cset, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveStartUntil(PROPVARIANT *cset, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveEndUntil(PROPVARIANT *cset, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI FindText(WCHAR *bstr, LONG cch, LONG flags, LONG *len) = 0;
    virtual HRESULT WINAPI FindTextStart(WCHAR *bstr, LONG cch, LONG flags, LONG *len) = 0;
    virtual HRESULT WINAPI FindTextEnd(WCHAR *bstr, LONG cch, LONG flags, LONG *len) = 0;
    virtual HRESULT WINAPI Delete(LONG unit, LONG count, LONG *delta) = 0;
    virtual HRESULT WINAPI Cut(PROPVARIANT *var) = 0;
    virtual HRESULT WINAPI Copy(PROPVARIANT *var) = 0;
    virtual HRESULT WINAPI Paste(PROPVARIANT *var, LONG fmt) = 0;
    virtual HRESULT WINAPI CanPaste(PROPVARIANT *var, LONG fmt, LONG *pb) = 0;
    virtual HRESULT WINAPI CanEdit(LONG *pb) = 0;
    virtual HRESULT WINAPI ChangeCase(LONG type) = 0;
    virtual HRESULT WINAPI GetPoint(LONG type, LONG *x, LONG *y) = 0;
    virtual HRESULT WINAPI SetPoint(LONG x, LONG y, LONG type, LONG extend) = 0;
    virtual HRESULT WINAPI ScrollIntoView(LONG val) = 0;
    virtual HRESULT WINAPI GetEmbeddedObject(tt::IUnknown **ppv) = 0;
};

struct ITextSelection_ : ITextRange_ {
    virtual HRESULT WINAPI GetFlags(LONG *flags) = 0;
    virtual HRESULT WINAPI SetFlags(LONG flags) = 0;
    virtual HRESULT WINAPI GetType(LONG *type) = 0;
    virtual HRESULT WINAPI MoveLeft(LONG unit, LONG count, LONG extend, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveRight(LONG unit, LONG count, LONG extend, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveUp(LONG unit, LONG count, LONG extend, LONG *delta) = 0;
    virtual HRESULT WINAPI MoveDown(LONG unit, LONG count, LONG extend, LONG *delta) = 0;
    virtual HRESULT WINAPI HomeKey(LONG unit, LONG extend, LONG *delta) = 0;
    virtual HRESULT WINAPI EndKey(LONG unit, LONG extend, LONG *delta) = 0;
    virtual HRESULT WINAPI TypeText(WCHAR *bstr) = 0;
};

struct ITextFont_ : IDispatch_ {
    virtual HRESULT WINAPI GetDuplicate(ITextFont_ **f) = 0;
    virtual HRESULT WINAPI SetDuplicate(ITextFont_ *f) = 0;
    virtual HRESULT WINAPI CanChange(LONG *pb) = 0;
    virtual HRESULT WINAPI IsEqual(ITextFont_ *f, LONG *pb) = 0;
    virtual HRESULT WINAPI Reset(LONG val) = 0;
    virtual HRESULT WINAPI GetStyle(LONG *v) = 0;
    virtual HRESULT WINAPI SetStyle(LONG v) = 0;
    virtual HRESULT WINAPI GetAllCaps(LONG *v) = 0;
    virtual HRESULT WINAPI SetAllCaps(LONG v) = 0;
    virtual HRESULT WINAPI GetAnimation(LONG *v) = 0;
    virtual HRESULT WINAPI SetAnimation(LONG v) = 0;
    virtual HRESULT WINAPI GetBackColor(LONG *v) = 0;
    virtual HRESULT WINAPI SetBackColor(LONG v) = 0;
    virtual HRESULT WINAPI GetBold(LONG *v) = 0;
    virtual HRESULT WINAPI SetBold(LONG v) = 0;
    virtual HRESULT WINAPI GetEmboss(LONG *v) = 0;
    virtual HRESULT WINAPI SetEmboss(LONG v) = 0;
    virtual HRESULT WINAPI GetForeColor(LONG *v) = 0;
    virtual HRESULT WINAPI SetForeColor(LONG v) = 0;
    virtual HRESULT WINAPI GetHidden(LONG *v) = 0;
    virtual HRESULT WINAPI SetHidden(LONG v) = 0;
    virtual HRESULT WINAPI GetEngrave(LONG *v) = 0;
    virtual HRESULT WINAPI SetEngrave(LONG v) = 0;
    virtual HRESULT WINAPI GetItalic(LONG *v) = 0;
    virtual HRESULT WINAPI SetItalic(LONG v) = 0;
    virtual HRESULT WINAPI GetKerning(float *v) = 0;
    virtual HRESULT WINAPI SetKerning(float v) = 0;
    virtual HRESULT WINAPI GetLanguageID(LONG *v) = 0;
    virtual HRESULT WINAPI SetLanguageID(LONG v) = 0;
    virtual HRESULT WINAPI GetName(WCHAR **v) = 0;
    virtual HRESULT WINAPI SetName(WCHAR *v) = 0;
    virtual HRESULT WINAPI GetOutline(LONG *v) = 0;
    virtual HRESULT WINAPI SetOutline(LONG v) = 0;
    virtual HRESULT WINAPI GetPosition(float *v) = 0;
    virtual HRESULT WINAPI SetPosition(float v) = 0;
    virtual HRESULT WINAPI GetProtected(LONG *v) = 0;
    virtual HRESULT WINAPI SetProtected(LONG v) = 0;
    virtual HRESULT WINAPI GetShadow(LONG *v) = 0;
    virtual HRESULT WINAPI SetShadow(LONG v) = 0;
    virtual HRESULT WINAPI GetSize(float *v) = 0;
    virtual HRESULT WINAPI SetSize(float v) = 0;
    virtual HRESULT WINAPI GetSmallCaps(LONG *v) = 0;
    virtual HRESULT WINAPI SetSmallCaps(LONG v) = 0;
    virtual HRESULT WINAPI GetSpacing(float *v) = 0;
    virtual HRESULT WINAPI SetSpacing(float v) = 0;
    virtual HRESULT WINAPI GetStrikeThrough(LONG *v) = 0;
    virtual HRESULT WINAPI SetStrikeThrough(LONG v) = 0;
    virtual HRESULT WINAPI GetSubscript(LONG *v) = 0;
    virtual HRESULT WINAPI SetSubscript(LONG v) = 0;
    virtual HRESULT WINAPI GetSuperscript(LONG *v) = 0;
    virtual HRESULT WINAPI SetSuperscript(LONG v) = 0;
    virtual HRESULT WINAPI GetUnderline(LONG *v) = 0;
    virtual HRESULT WINAPI SetUnderline(LONG v) = 0;
    virtual HRESULT WINAPI GetWeight(LONG *v) = 0;
    virtual HRESULT WINAPI SetWeight(LONG v) = 0;
};

struct ITextPara_ : IDispatch_ {
    virtual HRESULT WINAPI GetDuplicate(ITextPara_ **p) = 0;
    virtual HRESULT WINAPI SetDuplicate(ITextPara_ *p) = 0;
    virtual HRESULT WINAPI CanChange(LONG *pb) = 0;
    virtual HRESULT WINAPI IsEqual(ITextPara_ *p, LONG *pb) = 0;
    virtual HRESULT WINAPI Reset(LONG val) = 0;
    virtual HRESULT WINAPI GetStyle(LONG *v) = 0;
    virtual HRESULT WINAPI SetStyle(LONG v) = 0;
    virtual HRESULT WINAPI GetAlignment(LONG *v) = 0;
    virtual HRESULT WINAPI SetAlignment(LONG v) = 0;
    virtual HRESULT WINAPI GetHyphenation(LONG *v) = 0;
    virtual HRESULT WINAPI SetHyphenation(LONG v) = 0;
    virtual HRESULT WINAPI GetFirstLineIndent(float *v) = 0;
    virtual HRESULT WINAPI GetKeepTogether(LONG *v) = 0;
    virtual HRESULT WINAPI SetKeepTogether(LONG v) = 0;
    virtual HRESULT WINAPI GetKeepWithNext(LONG *v) = 0;
    virtual HRESULT WINAPI SetKeepWithNext(LONG v) = 0;
    virtual HRESULT WINAPI GetLeftIndent(float *v) = 0;
    virtual HRESULT WINAPI GetLineSpacing(float *v) = 0;
    virtual HRESULT WINAPI GetLineSpacingRule(LONG *v) = 0;
    virtual HRESULT WINAPI GetListAlignment(LONG *v) = 0;
    virtual HRESULT WINAPI SetListAlignment(LONG v) = 0;
    virtual HRESULT WINAPI GetListLevelIndex(LONG *v) = 0;
    virtual HRESULT WINAPI SetListLevelIndex(LONG v) = 0;
    virtual HRESULT WINAPI GetListStart(LONG *v) = 0;
    virtual HRESULT WINAPI SetListStart(LONG v) = 0;
    virtual HRESULT WINAPI GetListTab(float *v) = 0;
    virtual HRESULT WINAPI SetListTab(float v) = 0;
    virtual HRESULT WINAPI GetListType(LONG *v) = 0;
    virtual HRESULT WINAPI SetListType(LONG v) = 0;
    virtual HRESULT WINAPI GetNoLineNumber(LONG *v) = 0;
    virtual HRESULT WINAPI SetNoLineNumber(LONG v) = 0;
    virtual HRESULT WINAPI GetPageBreakBefore(LONG *v) = 0;
    virtual HRESULT WINAPI SetPageBreakBefore(LONG v) = 0;
    virtual HRESULT WINAPI GetRightIndent(float *v) = 0;
    virtual HRESULT WINAPI SetRightIndent(float v) = 0;
    virtual HRESULT WINAPI SetIndents(float start, float left, float right) = 0;
    virtual HRESULT WINAPI SetLineSpacing(LONG rule, float spacing) = 0;
    virtual HRESULT WINAPI GetSpaceAfter(float *v) = 0;
    virtual HRESULT WINAPI SetSpaceAfter(float v) = 0;
    virtual HRESULT WINAPI GetSpaceBefore(float *v) = 0;
    virtual HRESULT WINAPI SetSpaceBefore(float v) = 0;
    virtual HRESULT WINAPI GetWidowControl(LONG *v) = 0;
    virtual HRESULT WINAPI SetWidowControl(LONG v) = 0;
    virtual HRESULT WINAPI GetTabCount(LONG *cnt) = 0;
    virtual HRESULT WINAPI AddTab(float pos, LONG align, LONG leader) = 0;
    virtual HRESULT WINAPI ClearAllTabs() = 0;
    virtual HRESULT WINAPI DeleteTab(float pos) = 0;
    virtual HRESULT WINAPI GetTab(LONG i, float *pos, LONG *align, LONG *leader) = 0;
};

TT_GUID(IID_IDataObject_,    0x0000010E, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IEnumFORMATETC_, 0x00000103, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDropTarget_,    0x00000122, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IOleObject_,     0x00000112, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IViewObject_,    0x0000010D, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

struct IViewObject_ : tt::IUnknown {
    virtual HRESULT WINAPI Draw(DWORD dwDrawAspect, LONG lindex, void *pvAspect, void *ptd, HDC hdcTargetDev,
                                HDC hdcDraw, const RECT *lprcBounds, const RECT *lprcWBounds,
                                BOOL (WINAPI *pfnContinue)(ULONG_PTR), ULONG_PTR dwContinue) = 0;
    virtual HRESULT WINAPI GetColorSet(DWORD dwDrawAspect, LONG lindex, void *pvAspect, void *ptd, HDC hicTargetDev, void **ppColorSet) = 0;
    virtual HRESULT WINAPI Freeze(DWORD dwDrawAspect, LONG lindex, void *pvAspect, DWORD *pdwFreeze) = 0;
    virtual HRESULT WINAPI Unfreeze(DWORD dwFreeze) = 0;
    virtual HRESULT WINAPI SetAdvise(DWORD aspects, DWORD advf, tt::IUnknown *pAdvSink) = 0;
    virtual HRESULT WINAPI GetAdvise(DWORD *pAspects, DWORD *pAdvf, tt::IUnknown **ppAdvSink) = 0;
};

struct IOleObject_ : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(tt::IUnknown *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(tt::IUnknown **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(const WCHAR *szContainerApp, const WCHAR *szContainerObj) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, void *pmk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI InitFromData(void *pDataObject, BOOL fCreation, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD dwReserved, void **ppDataObject) = 0;
    virtual HRESULT WINAPI DoVerb(LONG iVerb, void *lpmsg, tt::IUnknown *pActiveSite, LONG lindex, HWND hwndParent, const RECT *lprcPosRect) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **ppEnumOleVerb) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD dwFormOfType, WCHAR **pszUserType) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD dwDrawAspect, SIZE *psizel) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, SIZE *psizel) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD dwAspect, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *pLogpal) = 0;
};

struct FORMATETC_ { WORD cfFormat; void *ptd; DWORD dwAspect; LONG lindex; DWORD tymed; };
struct STGMEDIUM_ { DWORD tymed; HANDLE h; tt::IUnknown *pUnkForRelease; };

struct IEnumFORMATETC_ : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, FORMATETC_ *rgelt, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumFORMATETC_ **out) = 0;
};

struct IDataObject_ : tt::IUnknown {
    virtual HRESULT WINAPI GetData(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual HRESULT WINAPI GetDataHere(FORMATETC_ *f, STGMEDIUM_ *m) = 0;
    virtual HRESULT WINAPI QueryGetData(FORMATETC_ *f) = 0;
    virtual HRESULT WINAPI GetCanonicalFormatEtc(FORMATETC_ *in, FORMATETC_ *out) = 0;
    virtual HRESULT WINAPI SetData(FORMATETC_ *f, STGMEDIUM_ *m, BOOL release) = 0;
    virtual HRESULT WINAPI EnumFormatEtc(DWORD dir, IEnumFORMATETC_ **out) = 0;
    virtual HRESULT WINAPI DAdvise(FORMATETC_ *f, DWORD advf, void *sink, DWORD *conn) = 0;
    virtual HRESULT WINAPI DUnadvise(DWORD conn) = 0;
    virtual HRESULT WINAPI EnumDAdvise(void **out) = 0;
};
struct POINTL_ { LONG x, y; };
struct IDropTarget_ : tt::IUnknown {
    virtual HRESULT WINAPI DragEnter(IDataObject_ *pDataObj, DWORD grfKeyState, POINTL_ pt, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI DragOver(DWORD grfKeyState, POINTL_ pt, DWORD *pdwEffect) = 0;
    virtual HRESULT WINAPI DragLeave() = 0;
    virtual HRESULT WINAPI Drop(IDataObject_ *pDataObj, DWORD grfKeyState, POINTL_ pt, DWORD *pdwEffect) = 0;
};

struct IRichEditOleCallback_ : tt::IUnknown {
    virtual HRESULT WINAPI GetNewStorage(void **stg) = 0;
    virtual HRESULT WINAPI GetInPlaceContext(void **frame, void **doc, void *info) = 0;
    virtual HRESULT WINAPI ShowContainerUI(BOOL show) = 0;
    virtual HRESULT WINAPI QueryInsertObject(const GUID *clsid, void *stg, LONG cp) = 0;
    virtual HRESULT WINAPI DeleteObject(void *oleobj) = 0;
    virtual HRESULT WINAPI QueryAcceptData(void *dataobj, WORD *cf, DWORD reco, BOOL really, HANDLE hmeta) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL enter_mode) = 0;
    virtual HRESULT WINAPI GetClipboardData(CHARRANGE_ *chrg, DWORD reco, void **dataobj) = 0;
    virtual HRESULT WINAPI GetDragDropEffect(BOOL drag, DWORD grfKeyState, DWORD *effect) = 0;
    virtual HRESULT WINAPI GetContextMenu(WORD seltype, void *oleobj, CHARRANGE_ *chrg, HANDLE *hmenu) = 0;
};

} // namespace tt_tom

namespace {

#ifdef __x86_64__
#define RE_THISCALL WINAPI
#else
#define RE_THISCALL __attribute__((thiscall))
#endif

struct re_IUnknown;
struct re_IUnknownVtbl {
    HRESULT (WINAPI *QueryInterface)(re_IUnknown *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(re_IUnknown *);
    ULONG (WINAPI *Release)(re_IUnknown *);
};
struct re_IUnknown { const re_IUnknownVtbl *lpVtbl; };

struct re_ITextHost;
struct re_ITextHostVtbl {
    HRESULT (WINAPI *QueryInterface)(re_ITextHost *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(re_ITextHost *);
    ULONG (WINAPI *Release)(re_ITextHost *);
    HDC (RE_THISCALL *TxGetDC)(re_ITextHost *);
    INT (RE_THISCALL *TxReleaseDC)(re_ITextHost *, HDC);
    BOOL (RE_THISCALL *TxShowScrollBar)(re_ITextHost *, INT, BOOL);
    BOOL (RE_THISCALL *TxEnableScrollBar)(re_ITextHost *, INT, INT);
    BOOL (RE_THISCALL *TxSetScrollRange)(re_ITextHost *, INT, LONG, INT, BOOL);
    BOOL (RE_THISCALL *TxSetScrollPos)(re_ITextHost *, INT, INT, BOOL);
    void (RE_THISCALL *TxInvalidateRect)(re_ITextHost *, const RECT *, BOOL);
    void (RE_THISCALL *TxViewChange)(re_ITextHost *, BOOL);
    BOOL (RE_THISCALL *TxCreateCaret)(re_ITextHost *, HANDLE, INT, INT);
    BOOL (RE_THISCALL *TxShowCaret)(re_ITextHost *, BOOL);
    BOOL (RE_THISCALL *TxSetCaretPos)(re_ITextHost *, INT, INT);
    BOOL (RE_THISCALL *TxSetTimer)(re_ITextHost *, UINT, UINT);
    void (RE_THISCALL *TxKillTimer)(re_ITextHost *, UINT);
    void (RE_THISCALL *TxScrollWindowEx)(re_ITextHost *, INT, INT, const RECT *, const RECT *, HANDLE, RECT *, UINT);
    void (RE_THISCALL *TxSetCapture)(re_ITextHost *, BOOL);
    void (RE_THISCALL *TxSetFocus)(re_ITextHost *);
    void (RE_THISCALL *TxSetCursor)(re_ITextHost *, HANDLE, BOOL);
    BOOL (RE_THISCALL *TxScreenToClient)(re_ITextHost *, POINT *);
    BOOL (RE_THISCALL *TxClientToScreen)(re_ITextHost *, POINT *);
    HRESULT (RE_THISCALL *TxActivate)(re_ITextHost *, LONG *);
    HRESULT (RE_THISCALL *TxDeactivate)(re_ITextHost *, LONG);
    HRESULT (RE_THISCALL *TxGetClientRect)(re_ITextHost *, RECT *);
    HRESULT (RE_THISCALL *TxGetViewInset)(re_ITextHost *, RECT *);
    HRESULT (RE_THISCALL *TxGetCharFormat)(re_ITextHost *, const void **);
    HRESULT (RE_THISCALL *TxGetParaFormat)(re_ITextHost *, const void **);
    COLORREF (RE_THISCALL *TxGetSysColor)(re_ITextHost *, int);
    HRESULT (RE_THISCALL *TxGetBackStyle)(re_ITextHost *, int *);
    HRESULT (RE_THISCALL *TxGetMaxLength)(re_ITextHost *, DWORD *);
    HRESULT (RE_THISCALL *TxGetScrollBars)(re_ITextHost *, DWORD *);
    HRESULT (RE_THISCALL *TxGetPasswordChar)(re_ITextHost *, WCHAR *);
    HRESULT (RE_THISCALL *TxGetAcceleratorPos)(re_ITextHost *, LONG *);
    HRESULT (RE_THISCALL *TxGetExtent)(re_ITextHost *, SIZE *);
    HRESULT (RE_THISCALL *OnTxCharFormatChange)(re_ITextHost *, const void *);
    HRESULT (RE_THISCALL *OnTxParaFormatChange)(re_ITextHost *, const void *);
    HRESULT (RE_THISCALL *TxGetPropertyBits)(re_ITextHost *, DWORD, DWORD *);
    HRESULT (RE_THISCALL *TxNotify)(re_ITextHost *, DWORD, void *);
    HANDLE (RE_THISCALL *TxImmGetContext)(re_ITextHost *);
    void (RE_THISCALL *TxImmReleaseContext)(re_ITextHost *, HANDLE);
    HRESULT (RE_THISCALL *TxGetSelectionBarWidth)(re_ITextHost *, LONG *);
};
struct re_ITextHost { const re_ITextHostVtbl *lpVtbl; };

struct re_ITextServices;
struct re_ITextServicesVtbl {
    HRESULT (WINAPI *QueryInterface)(re_ITextServices *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(re_ITextServices *);
    ULONG (WINAPI *Release)(re_ITextServices *);
    HRESULT (RE_THISCALL *TxSendMessage)(re_ITextServices *, UINT, WPARAM, LPARAM, LRESULT *);
    HRESULT (RE_THISCALL *TxDraw)(re_ITextServices *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, const RECT *, RECT *, BOOL (WINAPI *)(DWORD), DWORD, LONG);
    HRESULT (RE_THISCALL *TxGetHScroll)(re_ITextServices *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_THISCALL *TxGetVScroll)(re_ITextServices *, LONG *, LONG *, LONG *, LONG *, BOOL *);
    HRESULT (RE_THISCALL *OnTxSetCursor)(re_ITextServices *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT);
    HRESULT (RE_THISCALL *TxQueryHitPoint)(re_ITextServices *, DWORD, LONG, void *, void *, HDC, HDC, const RECT *, INT, INT, DWORD *);
    HRESULT (RE_THISCALL *OnTxInPlaceActivate)(re_ITextServices *, const RECT *);
    HRESULT (RE_THISCALL *OnTxInPlaceDeactivate)(re_ITextServices *);
    HRESULT (RE_THISCALL *OnTxUIActivate)(re_ITextServices *);
    HRESULT (RE_THISCALL *OnTxUIDeactivate)(re_ITextServices *);
    HRESULT (RE_THISCALL *TxGetText)(re_ITextServices *, WCHAR **);
    HRESULT (RE_THISCALL *TxSetText)(re_ITextServices *, LPCWSTR);
    HRESULT (RE_THISCALL *TxGetCurTargetX)(re_ITextServices *, LONG *);
    HRESULT (RE_THISCALL *TxGetBaseLinePos)(re_ITextServices *, LONG *);
    HRESULT (RE_THISCALL *TxGetNaturalSize)(re_ITextServices *, DWORD, HDC, HDC, void *, DWORD, const SIZE *, LONG *, LONG *);
    HRESULT (RE_THISCALL *TxGetDropTarget)(re_ITextServices *, void **);
    HRESULT (RE_THISCALL *OnTxPropertyBitsChange)(re_ITextServices *, DWORD, DWORD);
    HRESULT (RE_THISCALL *TxGetCachedSize)(re_ITextServices *, DWORD *, DWORD *);
};
struct re_ITextServices { const re_ITextServicesVtbl *lpVtbl; };

struct re_IRichEditOle;
struct re_IRichEditOleVtbl {
    HRESULT (WINAPI *QueryInterface)(re_IRichEditOle *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(re_IRichEditOle *);
    ULONG (WINAPI *Release)(re_IRichEditOle *);
    HRESULT (WINAPI *GetClientSite)(re_IRichEditOle *, void **);
    LONG (WINAPI *GetObjectCount)(re_IRichEditOle *);
    LONG (WINAPI *GetLinkCount)(re_IRichEditOle *);
    HRESULT (WINAPI *GetObject)(re_IRichEditOle *, LONG, void *, DWORD);
    HRESULT (WINAPI *InsertObject)(re_IRichEditOle *, void *);
    HRESULT (WINAPI *ConvertObject)(re_IRichEditOle *, LONG, const GUID *, const char *);
    HRESULT (WINAPI *ActivateAs)(re_IRichEditOle *, const GUID *, const GUID *);
    HRESULT (WINAPI *SetHostNames)(re_IRichEditOle *, const char *, const char *);
    HRESULT (WINAPI *SetLinkAvailable)(re_IRichEditOle *, LONG, BOOL);
    HRESULT (WINAPI *SetDvaspect)(re_IRichEditOle *, LONG, DWORD);
    HRESULT (WINAPI *HandsOffStorage)(re_IRichEditOle *, LONG);
    HRESULT (WINAPI *SaveCompleted)(re_IRichEditOle *, LONG, void *);
    HRESULT (WINAPI *InPlaceDeactivate)(re_IRichEditOle *);
    HRESULT (WINAPI *ContextSensitiveHelp)(re_IRichEditOle *, BOOL);
    HRESULT (WINAPI *GetClipboardData)(re_IRichEditOle *, CHARRANGE_ *, DWORD, void **);
    HRESULT (WINAPI *ImportDataObject)(re_IRichEditOle *, void *, WORD, HANDLE);
};
struct re_IRichEditOle {
    const re_IRichEditOleVtbl *lpVtbl;
    re *ed;
    re_IUnknown *outer;
};

struct TomDocAdapter;
struct text_services_ifaces {
    re_IUnknown inner_unk;
    re_ITextServices ts_iface;
};
struct text_services : text_services_ifaces {
    re_IRichEditOle ole_iface;
    TomDocAdapter *doc_iface;
    re_IUnknown *outer_unk;
    re_ITextHost *host;
    LONG ref;
    bool in_place_active;
    bool ui_active;
    DWORD cached_w, cached_h;
    re editor;
};

text_services *ts_from_unk(re_IUnknown *u) { return static_cast<text_services *>((text_services_ifaces *)((char *)u - offsetof(text_services_ifaces, inner_unk))); }
text_services *ts_from_ts(re_ITextServices *t) { return static_cast<text_services *>((text_services_ifaces *)((char *)t - offsetof(text_services_ifaces, ts_iface))); }

bool guid_eq(const GUID *a, const GUID *b) { return a && b && !memcmp(a, b, sizeof(GUID)); }

template <typename Fn>
Fn ts_unk_slot(re_IUnknown *u, Fn re_IUnknownVtbl::*m)
{
    void *vt = nullptr;
    if (!u || !tt_peek_ptr(u, &vt) || !vt || !tt_mem_readable(vt, sizeof(re_IUnknownVtbl))) return nullptr;
    Fn fn = nullptr;
    const auto *v = (const re_IUnknownVtbl *)vt;
    if (!tt_peek_ptr(&(v->*m), (void **)&fn) || !fn || !tt_code_callable((const void *)fn)) return nullptr;
    return fn;
}

template <typename Fn>
Fn ts_host_slot(re_ITextHost *h, Fn re_ITextHostVtbl::*m)
{
    void *vt = nullptr;
    if (!h || !tt_peek_ptr(h, &vt) || !vt || !tt_mem_readable(vt, sizeof(re_ITextHostVtbl))) return nullptr;
    Fn fn = nullptr;
    const auto *v = (const re_ITextHostVtbl *)vt;
    if (!tt_peek_ptr(&(v->*m), (void **)&fn) || !fn || !tt_code_callable((const void *)fn)) return nullptr;
    return fn;
}

extern const re_IUnknownVtbl ts_inner_vtbl;
extern const re_IUnknownVtbl host_unk_vtbl;

/* SIB-H15P4-5: track live text_services::inner_unk and re_ole_host::unk instances so
 * spoofed guest objects copying &ts_inner_vtbl / &host_unk_vtbl cannot downcast/corrupt memory. */
struct ReLiveUnk {
    const re_IUnknownVtbl *vtbl;
    LONG *ref;
    void (*destroy)(re_IUnknown *);
};
pthread_mutex_t g_re_unk_mu = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const re_IUnknown *, ReLiveUnk> g_re_live_unks;

bool re_unk_register(const re_IUnknown *u, const re_IUnknownVtbl *vt, LONG *ref, void (*destroy)(re_IUnknown *))
{
    tt::ScopedLock lk(g_re_unk_mu);
    if (!g_re_live_unks.count(u) && !tt::try_hash_insert_probe(g_re_live_unks)) return false;
    g_re_live_unks[u] = { vt, ref, destroy };
    return true;
}
void re_unk_unregister(const re_IUnknown *u)
{
    tt::ScopedLock lk(g_re_unk_mu);
    g_re_live_unks.erase(u);
}
WINAPI bool re_unk_try_addref(re_IUnknown *u, const void *vt, ULONG *ret_out)
{
    tt::ScopedLock lk(g_re_unk_mu);
    auto it = g_re_live_unks.find(u);
    if (it == g_re_live_unks.end() || it->second.vtbl != vt) return false;
    LONG cur = __atomic_load_n(it->second.ref, __ATOMIC_RELAXED);
    while (cur > 0) {
        if (__atomic_compare_exchange_n(it->second.ref, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            if (ret_out) *ret_out = (ULONG)(cur + 1);
            return true;
        }
    }
    return false;
}
WINAPI ULONG re_unk_checked_release(re_IUnknown *u, const void *vt)
{
    void (*destroy)(re_IUnknown *) = nullptr;
    LONG next = 0;
    {
        tt::ScopedLock lk(g_re_unk_mu);
        auto it = g_re_live_unks.find(u);
        if (it == g_re_live_unks.end() || it->second.vtbl != vt) return 0;
        LONG cur = __atomic_load_n(it->second.ref, __ATOMIC_RELAXED);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(it->second.ref, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                next = cur - 1;
                if (next == 0) {
                    destroy = it->second.destroy;
                    g_re_live_unks.erase(it);
                }
                break;
            }
        }
        if (cur == 0) return 0;
    }
    if (destroy) destroy(u);
    return (ULONG)next;
}

WINAPI HRESULT re_outer_qi(re_IUnknown *u, const GUID *iid, void **out)
{
    void *vt = nullptr;
    if (!u || !tt_peek_ptr(u, &vt) || !vt) {
        if (out) { void *z = nullptr; (void)re_poke(out, z); }
        return (HRESULT)0x8000FFFF;
    }
    if (vt == &ts_inner_vtbl || vt == &host_unk_vtbl) {
        if (!re_unk_try_addref(u, vt, nullptr)) {
            if (out) { void *z = nullptr; (void)re_poke(out, z); }
            return (HRESULT)0x8000FFFF;
        }
        auto *v = (const re_IUnknownVtbl *)vt;
        tt::UnwindUndo pin_undo(u, vt == &ts_inner_vtbl
            ? [](void *p) { re_unk_checked_release((re_IUnknown *)p, &ts_inner_vtbl); }
            : [](void *p) { re_unk_checked_release((re_IUnknown *)p, &host_unk_vtbl); });
        HRESULT hr = v->QueryInterface(u, iid, out);
        pin_undo.end();
        re_unk_checked_release(u, vt);
        return hr;
    }
    auto fn = ts_unk_slot(u, &re_IUnknownVtbl::QueryInterface);
    if (!fn) {
        if (out) { void *z = nullptr; (void)re_poke(out, z); }
        return (HRESULT)0x8000FFFF;
    }
    tt::AppCall app;
    return fn(u, iid, out);
}

WINAPI TT_NOSP bool re_outer_addref_checked(re_IUnknown *u, ULONG *ret_out = nullptr)
{
    void *vt = nullptr;
    if (!u || !tt_peek_ptr(u, &vt) || !vt) return false;
    if (vt == &ts_inner_vtbl || vt == &host_unk_vtbl)
        return re_unk_try_addref(u, vt, ret_out);
    auto fn = ts_unk_slot(u, &re_IUnknownVtbl::AddRef);
    if (!fn) return false;
    ULONG r;
    { tt::AppCall app; r = fn(u); }
    if (ret_out) *ret_out = r;
    return true;
}

WINAPI TT_NOSP ULONG re_outer_addref(re_IUnknown *u)
{
    ULONG r = 0;
    return re_outer_addref_checked(u, &r) ? r : 0;
}

WINAPI TT_NOSP ULONG re_outer_release(re_IUnknown *u)
{
    void *vt = nullptr;
    if (!u || !tt_peek_ptr(u, &vt) || !vt) return 0;
    if (vt == &ts_inner_vtbl || vt == &host_unk_vtbl)
        return re_unk_checked_release(u, vt);
    auto fn = ts_unk_slot(u, &re_IUnknownVtbl::Release);
    if (!fn) return 0;
    tt::AppCall app;
    return fn(u);
}

void re_ole_unwind_release(void *p);

template <typename T>
static HRESULT re_qi_guest(tt::IUnknown *u, const GUID &iid, T **out)
{
    *out = nullptr;
    struct QiStage { GUID iid; void *out; };
    auto *st = (QiStage *)tt_heap_alloc(sizeof(QiStage), true);
    if (!st) return E_OUTOFMEMORY;
    tt::UnwindUndo st_undo(st, tt_heap_free);
    st->iid = iid;
    HRESULT hr;
    { tt::AppCall app; hr = u->QueryInterface(st->iid, &st->out); }
    *out = static_cast<T *>(st->out);
    st_undo.end();
    tt_heap_free(st);
    return hr;
}

struct ReOuterPin {
    re_IUnknown *u;
    tt::UnwindUndo guard;
    __attribute__((always_inline)) explicit ReOuterPin(re_IUnknown *outer)
        : u(nullptr), guard(nullptr, [](void *p) { re_outer_release((re_IUnknown *)p); })
    {
        if (re_outer_addref_checked(outer)) { u = outer; guard.held(u); }
    }
    __attribute__((always_inline)) ~ReOuterPin()
    {
        guard.end();
        if (u) re_outer_release(u);
    }
    ReOuterPin(const ReOuterPin &) = delete;
    ReOuterPin &operator=(const ReOuterPin &) = delete;
};

ULONG WINAPI ts_inner_addref(re_IUnknown *iface);
ULONG WINAPI ts_inner_release(re_IUnknown *iface);
HRESULT WINAPI TT_NOSP ts_inner_qi(re_IUnknown *iface, const GUID *iid, void **out)
{
    void *null_p = nullptr;
    if (!re_poke(out, null_p)) return (HRESULT)0x80004003; /* E_POINTER */
    GUID g{};
    if (!re_peek(iid, &g)) return (HRESULT)0x80070057;
    text_services *s = ts_from_unk(iface);
    void *res = nullptr;
    if (guid_eq(&g, &re_IID_IUnknown)) res = &s->inner_unk;
    else if (guid_eq(&g, &exp_IID_ITextServices)) res = &s->ts_iface;
    else if (guid_eq(&g, &exp_IID_IRichEditOle)) res = &s->ole_iface;
    else if (guid_eq(&g, &tt_tom::IID_ITextDocument) || guid_eq(&g, &tt_tom::IID_ITextDocument2Old) || guid_eq(&g, &tt_tom::IID_IDispatch))
        res = s->doc_iface;
    else return (HRESULT)0x80004002; /* E_NOINTERFACE */
    if (res == &s->inner_unk) {
        ts_inner_addref(&s->inner_unk);
        if (!re_poke(out, res)) { ts_inner_release(&s->inner_unk); return (HRESULT)0x80004003; }
    } else {
        if (!re_outer_addref_checked(s->outer_unk)) return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
        if (!re_poke(out, res)) { re_outer_release(s->outer_unk); return (HRESULT)0x80004003; }
    }
    return 0;
}
ULONG WINAPI ts_inner_addref(re_IUnknown *iface)
{
    text_services *s = ts_from_unk(iface);
    return (ULONG)__atomic_add_fetch(&s->ref, 1, __ATOMIC_RELAXED);
}
void tom_doc_destroy(TomDocAdapter *d);
void ts_inner_destroy(re_IUnknown *iface)
{
    text_services *s = ts_from_unk(iface);
    re_ole_cleanup(&s->editor);
    tom_doc_destroy(s->doc_iface);
    free_fonts(&s->editor);
    delete s;
}
ULONG WINAPI ts_inner_release(re_IUnknown *iface)
{
    text_services *s = ts_from_unk(iface);
    LONG r = __atomic_sub_fetch(&s->ref, 1, __ATOMIC_ACQ_REL);
    if (r == 0) {
        re_unk_unregister(&s->inner_unk);
        ts_inner_destroy(iface);
    }
    return (ULONG)r;
}
const re_IUnknownVtbl ts_inner_vtbl = { ts_inner_qi, ts_inner_addref, ts_inner_release };
/* a host may drop its last reference inside a host callback (TxNotify, TxViewChange, ...): s lives until the call returns */
struct ts_hold {
    text_services *s;
    tt::UnwindUndo guard;
    __attribute__((always_inline)) explicit ts_hold(text_services *x)
        : s(x), guard(nullptr, [](void *p) { ts_inner_release(&static_cast<text_services *>(p)->inner_unk); })
    {
        ts_inner_addref(&s->inner_unk);
        guard.held(s);
    }
    __attribute__((always_inline)) ~ts_hold()
    {
        guard.end();
        ts_inner_release(&s->inner_unk);
    }
    ts_hold(const ts_hold &) = delete;
    ts_hold &operator=(const ts_hold &) = delete;
};

HRESULT WINAPI ts_qi(re_ITextServices *iface, const GUID *iid, void **out)
{
    return re_outer_qi(ts_from_ts(iface)->outer_unk, iid, out);
}
ULONG WINAPI TT_NOSP ts_addref(re_ITextServices *iface)
{
    return re_outer_addref(ts_from_ts(iface)->outer_unk);
}
ULONG WINAPI ts_release(re_ITextServices *iface)
{
    return re_outer_release(ts_from_ts(iface)->outer_unk);
}

void ts_sync_host_rect(text_services *s, const RECT *prc)
{
    RECT rc = s->editor.user_rect;
    if (prc) {
        if (!re_peek(prc, &rc)) return;
    } else if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxGetClientRect)) {
        RECT hr_rc = {};
        HRESULT hr;
        { tt::AppCall app; hr = fn(s->host, &hr_rc); }
        if (hr == 0) rc = hr_rc;
    }
    s->editor.user_rect = rc;
    s->editor.use_user_rect = true;
    s->editor.dirty = true;
    s->cached_w = (DWORD)std::max<LONG>(0, rc.right - rc.left);
    s->cached_h = (DWORD)std::max<LONG>(0, rc.bottom - rc.top);
}

HRESULT RE_THISCALL ts_TxSendMessage(re_ITextServices *iface, UINT msg, WPARAM wp, LPARAM lp, LRESULT *plres)
{
    text_services *s = ts_from_ts(iface);
    ts_hold hold(s);
    re *e = &s->editor;
    LRESULT res = 0;
    HRESULT hr = 0; /* S_OK */
    switch (msg) {
    case 0x000C: { /* WM_SETTEXT */
        const char *a = (const char *)lp;
        char first_ch = 0;
        std::string rtf_buf;
        if (a && re_peek(a, &first_ch) && first_ch == '{' && tt_peek_guest_astr(a, rtf_buf) &&
            rtf_buf.size() >= 5 && is_rtf(rtf_buf.data(), std::min<size_t>(rtf_buf.size(), 6))) {
            load_rtf(e, rtf_buf.data(), rtf_buf.size(), false, false);
        } else {
            doc nd;
            {
                std::u16string t;
                if (lp && !tt_peek_guest_wstr((const WCHAR *)lp, t)) { res = 0; break; }
                nd = text_doc(e, t);
            }
            set_document(e, std::move(nd), false);
        }
        e->modified = false;
        if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxViewChange)) { tt::AppCall app; fn(s->host, TRUE); }
        res = 1;
        break;
    }
    case 0x000D: { /* WM_GETTEXT */
        std::u16string t = range_text(e, 0, len(e), true, false);
        res = copy_out(e, t, (void *)lp, (long)wp, false);
        break;
    }
    case 0x000E: { /* WM_GETTEXTLENGTH */
        res = (LRESULT)range_text(e, 0, len(e), true, false).size();
        break;
    }
    case EM_GETSEL_: {
        int lo = sel_lo(e), hi = sel_hi(e);
        if (wp) (void)re_poke((DWORD *)wp, (DWORD)lo);
        if (lp) (void)re_poke((DWORD *)lp, (DWORD)hi);
        res = UI_MAKELONG(lo & 0xFFFF, hi & 0xFFFF);
        break;
    }
    case EM_SETSEL_: {
        int old_lo = sel_lo(e), old_hi = sel_hi(e);
        int a = (int)(LONG)wp, b = (int)(LONG)lp;
        if (a == -1) a = b = sel_hi(e);
        else { if (a < 0) a = 0; if (b < 0) b = len(e) + 1; }
        set_sel_raw(e, a, b);
        if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxViewChange)) { tt::AppCall app; fn(s->host, TRUE); }
        if ((sel_lo(e) != old_lo || sel_hi(e) != old_hi) && len(e) > 0 && (e->event_mask & ENM_SELCHANGE)) {
            if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxNotify)) {
                SELCHANGE_ sc = {};
                sc.chrg.cpMin = sel_lo(e); sc.chrg.cpMax = sel_hi(e);
                sc.seltyp = (WORD)re_selection_type(e);
                tt::AppCall app;
                fn(s->host, EN_SELCHANGE, &sc);
            }
        }
        res = 0;
        break;
    }
    case EM_EXGETSEL_: {
        CHARRANGE_ cr = { sel_lo(e), sel_hi(e) };
        if (lp) (void)re_poke((CHARRANGE_ *)lp, cr);
        break;
    }
    case EM_EXSETSEL_: {
        int old_lo = sel_lo(e), old_hi = sel_hi(e);
        CHARRANGE_ cr{};
        if (re_peek((const CHARRANGE_ *)lp, &cr)) {
            int a = cr.cpMin, b = cr.cpMax;
            if (a == 0 && b == -1) { a = 0; b = len(e) + 1; }
            else { if (a < 0) a = len(e) + 1; if (b < 0) b = len(e) + 1; }
            set_sel_raw(e, a, b);
        }
        if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxViewChange)) { tt::AppCall app; fn(s->host, TRUE); }
        if ((sel_lo(e) != old_lo || sel_hi(e) != old_hi) && len(e) > 0 && (e->event_mask & ENM_SELCHANGE)) {
            if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxNotify)) {
                SELCHANGE_ sc = {};
                sc.chrg.cpMin = sel_lo(e); sc.chrg.cpMax = sel_hi(e);
                sc.seltyp = (WORD)re_selection_type(e);
                tt::AppCall app;
                fn(s->host, EN_SELCHANGE, &sc);
            }
        }
        res = sel_hi(e);
        break;
    }
    case EM_REPLACESEL_: {
        DeadOleGuard dead;
        size_t norm_len = 0;
        {
            std::u16string t;
            if (lp && !tt_peek_guest_wstr((const WCHAR *)lp, t)) { res = 0; break; }
            int n = len(e);
            int lo = std::min(sel_lo(e), n), hi = std::min(sel_hi(e), n);
            if (lo > hi) lo = hi;
            std::u16string norm = normalize(t, !is_multiline(e));
            norm_len = norm.size();
            if (wp) push_undo_range(e, lo, hi, (int)norm_len, false, &dead.vec());
            else { re_ole_detach_snaps(e->undo, dead.vec()); re_ole_detach_snaps(e->redo, dead.vec()); }
            replace_range(e, lo, hi, plain_doc(norm, e->ins_cf, pf_at(e, lo), e->d), &dead.vec());
            set_sel_raw(e, lo + (int)norm_len, lo + (int)norm_len);
            if (lo != hi || norm_len) e->modified = true;
            e->dirty = true;
        }
        if (s->in_place_active) {
            RECT rc = e->user_rect;
            if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxGetClientRect)) { tt::AppCall app; fn(s->host, &rc); }
            int prev_y = e->yscroll;
            layout(e);
            scroll_to(e, e->caret);
            if (e->yscroll != prev_y) {
                if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxScrollWindowEx)) {
                    tt::AppCall app;
                    fn(s->host, 0, prev_y - e->yscroll, &rc, &rc, nullptr, nullptr, 0);
                }
            }
        }
        if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxViewChange)) { tt::AppCall app; fn(s->host, TRUE); }
        dead.flush();
        res = (LRESULT)norm_len;
        break;
    }
    case EM_GETTEXTLENGTHEX_: {
        res = get_text_length_ex(e, (const GETTEXTLENGTHEX_ *)wp);
        break;
    }
    case EM_GETTEXTEX_:
        res = get_text_ex(e, (const GETTEXTEX_ *)wp, (void *)lp);
        break;
    case EM_SETTEXTEX_: {
        SETTEXTEX_ st_cp = {};
        if (wp && !tt_peek_copy(&st_cp, (const void *)wp, sizeof st_cp)) { res = 0; break; }
        UINT cp = wp ? st_cp.codepage : 1200;
        bool sel_only = wp && (st_cp.flags & ST_SELECTION);
        std::u16string t;
        if (lp) {
            if (cp == 1200) {
                if (!tt_peek_guest_wstr((const WCHAR *)lp, t)) { res = 0; break; }
            } else {
                std::string raw;
                if (!tt_peek_guest_astr((const char *)lp, raw)) { res = 0; break; }
                t = cp_decode(tt_cp_resolve(cp), raw.data(), raw.size());
            }
        }
        if (sel_only) {
            DeadOleGuard dead;
            {
                int n = len(e);
                int lo = std::min(sel_lo(e), n), hi = std::min(sel_hi(e), n);
                if (lo > hi) lo = hi;
                std::u16string norm = normalize(t, !is_multiline(e));
                std::u16string().swap(t);
                replace_range(e, lo, hi, plain_doc(norm, e->ins_cf, pf_at(e, lo), e->d), &dead.vec());
                set_sel_raw(e, lo + (int)norm.size(), lo + (int)norm.size());
                e->modified = true;
                e->dirty = true;
            }
            dead.flush();
        } else {
            doc nd = text_doc(e, t);
            std::u16string().swap(t);
            set_document(e, std::move(nd), false);
            e->modified = false;
            e->dirty = true;
        }
        res = 1;
        break;
    }
    case EM_GETTEXTRANGE_: {
        TEXTRANGE_ tr{};
        if (!lp || !tt_mem_readable((const void *)lp, sizeof tr) || !tt_probe_peek_copy(&tr, (const void *)lp, sizeof tr) || !tr.text) { res = 0; break; }
        int a = tr.chrg.cpMin, b = tr.chrg.cpMax;
        if (b == -1) b = len(e);
        std::u16string t = range_text(e, a, b, false, false, false, true);
        if (!tt_mem_writable(tr.text, (t.size() + 1) * 2)) { res = 0; break; }
        if (!t.empty() && !tt_probe_poke_copy(tr.text, t.data(), t.size() * 2)) { res = 0; break; }
        WCHAR nul = 0;
        if (!tt_probe_poke_copy((WCHAR *)tr.text + t.size(), &nul, sizeof nul)) { res = 0; break; }
        res = (LRESULT)t.size();
        break;
    }
    case EM_GETSELTEXT_: {
        std::u16string t = range_text(e, sel_lo(e), sel_hi(e), false, false, false, true);
        if (lp) {
            if (!tt_mem_writable((void *)lp, (t.size() + 1) * 2)) { res = 0; break; }
            if (!t.empty() && !tt_probe_poke_copy((void *)lp, t.data(), t.size() * 2)) { res = 0; break; }
            WCHAR nul = 0;
            if (!tt_probe_poke_copy((WCHAR *)lp + t.size(), &nul, sizeof nul)) { res = 0; break; }
        }
        res = (LRESULT)t.size();
        break;
    }
    case EM_GETLINECOUNT_: layout(e); res = (LRESULT)e->lines.size(); break;
    case EM_LINEINDEX_: res = line_index(e, (int)wp); break;
    case EM_LINELENGTH_: res = line_length(e, (int)wp); break;
    case EM_LINEFROMCHAR_: case EM_EXLINEFROMCHAR_: {
        int p = (msg == EM_EXLINEFROMCHAR_) ? (int)lp : (int)wp;
        res = line_of(e, p < 0 ? std::min(e->caret, len(e)) : p);
        break;
    }
    case EM_GETMODIFY_: res = e->modified ? (LRESULT)-1 : 0; break;
    case EM_SETMODIFY_: e->modified = wp != 0; break;
    case EM_LIMITTEXT_: case EM_EXLIMITTEXT_: {
        long lim = (msg == EM_EXLIMITTEXT_) ? (long)lp : (long)wp;
        e->limit = lim > 0 ? lim : 65535;
        break;
    }
    case EM_GETLIMITTEXT_: res = e->limit; break;
    case EM_CANUNDO_: res = !e->undo.empty(); break;
    case EM_CANREDO_: res = !e->redo.empty(); break;
    case EM_EMPTYUNDOBUFFER_: re_ole_clear_undo(e); e->typing = false; e->undo_fresh = false; break;
    case EM_SETUNDOLIMIT_:
        e->undo_limit = (int)wp < 0 ? 100 : (int)wp;   /* as the window: a negative int is the default 100 */
        if (e->undo_limit > 0) { e->undo_disabled = false; e->last_undo_status = true; }
        if (!e->undo_limit) { e->last_undo_status = e->last_redo_status = false; e->undo_fresh = false; re_ole_clear_undo(e); e->typing = false; }
        else re_ole_trim_undo(e);
        res = e->undo_limit;
        break;
    case EM_GETEVENTMASK_: res = (LRESULT)e->event_mask; break;
    case EM_SETEVENTMASK_: { DWORD old = e->event_mask; e->event_mask = (DWORD)lp; res = (LRESULT)old; break; }
    case EM_SETBKGNDCOLOR_: { COLORREF old = bk_color(e); e->sys_bk = wp != 0; if (!wp) e->bk = (COLORREF)lp; res = (LRESULT)old; break; }
    case EM_GETTEXTMODE_: res = e->text_mode; break;
    case EM_GETZOOM_:
        if (wp) (void)re_poke((int *)wp, e->zoom_num);
        if (lp) (void)re_poke((int *)lp, e->zoom_den);
        res = TRUE;
        break;
    case EM_SETZOOM_: {
        int num = (int)wp, den = (int)lp;
        if (num == 0 && den == 0) { e->zoom_num = e->zoom_den = 0; res = TRUE; }
        else if (num > 0 && den > 0 && (int64_t)num * 64 > den && num < (int64_t)den * 64) { e->zoom_num = num; e->zoom_den = den; res = TRUE; }
        else res = FALSE;
        if (res) { free_fonts(e); e->dirty = true; }
        break;
    }
    case EM_GETOLEINTERFACE_: {
        void *ole_p = &s->ole_iface;
        if (lp && re_poke((void **)lp, ole_p)) {
            s->ole_iface.lpVtbl->AddRef(&s->ole_iface);
            res = TRUE;
        }
        break;
    }
    case EM_SETOLECALLBACK_:
        res = re_ole_set_callback(&s->editor, (void *)lp);
        break;
    case EM_GETCHARFORMAT_: res = get_char_format(e, wp, (void *)lp); break;
    case EM_SETCHARFORMAT_: res = set_char_format(e, wp, (const void *)lp); break;
    case EM_GETPARAFORMAT_: res = get_para_format(e, (PARAFORMAT2_ *)lp); break;
    case EM_SETPARAFORMAT_: res = set_para_format(e, (const PARAFORMAT2_ *)lp); break;
    case 0x00B7: /* EM_SCROLLCARET */
        scroll_to(e, e->caret);
        res = 0;
        break;
    case 0x0115: { /* WM_VSCROLL */
        WORD code = (WORD)(wp & 0xFFFFu);
        layout(e);
        RECT fr = format_rect(e);
        int page = std::max(1, (int)(fr.bottom - fr.top));
        int maxy = std::max(0, e->doc_h - page);
        int ny = e->yscroll;
        if (code == 0 /* SB_LINEUP */) ny -= 16;
        else if (code == 1 /* SB_LINEDOWN */) ny += 16;
        else if (code == 2 /* SB_PAGEUP */) ny -= page;
        else if (code == 3 /* SB_PAGEDOWN */) ny += page;
        else if (code == 4 || code == 5 /* THUMBPOSITION/TRACK */) ny = (int)((wp >> 16) & 0xFFFFu);
        else if (code == 6 /* SB_TOP */) ny = 0;
        else if (code == 7 /* SB_BOTTOM */) ny = maxy;
        e->yscroll = std::clamp(ny, 0, maxy);
        if (code != 4 && code != 5 && code != 8 && (e->event_mask & ENM_SCROLL)) {
            if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxNotify)) { tt::AppCall app; fn(s->host, EN_VSCROLL, nullptr); }
        }
        res = 0;
        break;
    }
    case 0x0114: { /* WM_HSCROLL */
        WORD code = (WORD)(wp & 0xFFFFu);
        if (code != 4 && code != 5 && code != 8 && (e->event_mask & ENM_SCROLL)) {
            if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxNotify)) { tt::AppCall app; fn(s->host, EN_HSCROLL, nullptr); }
        }
        res = 0;
        break;
    }
    case EM_SELECTIONTYPE_:
        res = re_selection_type(&s->editor);
        break;
    default:
        hr = 1; /* S_FALSE */
        break;
    }
    if (plres) tt_poke_copy(plres, &res, sizeof res);
    return hr;
}

HRESULT RE_THISCALL ts_TxDraw(re_ITextServices *iface, DWORD aspect, LONG lindex, void *pvAspect, void *ptd,
                              HDC hdcDraw, HDC hicTargetDev, const RECT *lprcBounds, const RECT *lprcWBounds,
                              RECT *lprcUpdate, BOOL (WINAPI *pfnContinue)(DWORD), DWORD dwContinue, LONG lViewId)
{
    (void)aspect; (void)lindex; (void)pvAspect; (void)ptd; (void)hicTargetDev; (void)lprcWBounds;
    (void)lprcUpdate; (void)pfnContinue; (void)dwContinue;
    text_services *s = ts_from_ts(iface);
    if (s->editor.freeze_count > 0 && lViewId == 0 /* TXTVIEW_ACTIVE */) return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
    ts_hold hold(s);
    if (!s->in_place_active) {
        if (!lprcBounds) return (HRESULT)0x80070057; /* E_INVALIDARG */
        if (!hdcDraw) return (HRESULT)0x80004005; /* E_FAIL */
    }
    if (lprcBounds) ts_sync_host_rect(s, lprcBounds);
    if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxNotify)) { tt::AppCall app; fn(s->host, EN_UPDATE, nullptr); }
    if (hdcDraw) paint(&s->editor, hdcDraw);
    return 0;
}

TT_NOSP HRESULT RE_THISCALL ts_TxGetHScroll(re_ITextServices *iface, LONG *plMin, LONG *plMax, LONG *plPos, LONG *plPage, BOOL *pfEnabled)
{
    if ((plMin && !tt_mem_writable(plMin, sizeof(*plMin))) ||
        (plMax && !tt_mem_writable(plMax, sizeof(*plMax))) ||
        (plPos && !tt_mem_writable(plPos, sizeof(*plPos))) ||
        (plPage && !tt_mem_writable(plPage, sizeof(*plPage))) ||
        (pfEnabled && !tt_mem_writable(pfEnabled, sizeof(*pfEnabled))))
        return (HRESULT)0x80004003; /* E_POINTER */
    text_services *s = ts_from_ts(iface);
    LONG vmin = 0, vmax = 0, vpos = 0, vpage = 0;
    BOOL ven = FALSE;
    if (s->in_place_active) {
        layout(&s->editor);
        RECT fr = format_rect(&s->editor);
        LONG page = std::max<LONG>(0, fr.right - fr.left);
        bool over = s->editor.doc_w > page;
        vmax = over ? s->editor.doc_w : 0;
        vpos = s->editor.xscroll;
        vpage = page;
        ven = s->editor.want_hscroll && over;
    }
    if ((plMin && !re_poke(plMin, vmin)) || (plMax && !re_poke(plMax, vmax)) ||
        (plPos && !re_poke(plPos, vpos)) || (plPage && !re_poke(plPage, vpage)) ||
        (pfEnabled && !re_poke(pfEnabled, ven)))
        return (HRESULT)0x80004003;
    return 0;
}

TT_NOSP HRESULT RE_THISCALL ts_TxGetVScroll(re_ITextServices *iface, LONG *plMin, LONG *plMax, LONG *plPos, LONG *plPage, BOOL *pfEnabled)
{
    if ((plMin && !tt_mem_writable(plMin, sizeof(*plMin))) ||
        (plMax && !tt_mem_writable(plMax, sizeof(*plMax))) ||
        (plPos && !tt_mem_writable(plPos, sizeof(*plPos))) ||
        (plPage && !tt_mem_writable(plPage, sizeof(*plPage))) ||
        (pfEnabled && !tt_mem_writable(pfEnabled, sizeof(*pfEnabled))))
        return (HRESULT)0x80004003; /* E_POINTER */
    text_services *s = ts_from_ts(iface);
    LONG vmin = 0, vmax = 0, vpos = 0, vpage = 0;
    BOOL ven = FALSE;
    if (s->in_place_active) {
        layout(&s->editor);
        RECT fr = format_rect(&s->editor);
        LONG page = std::max<LONG>(0, fr.bottom - fr.top);
        bool over = s->editor.doc_h > page;
        vmax = over ? s->editor.doc_h : 0;
        vpos = s->editor.yscroll;
        vpage = page;
        ven = s->editor.want_vscroll && over;
    }
    if ((plMin && !re_poke(plMin, vmin)) || (plMax && !re_poke(plMax, vmax)) ||
        (plPos && !re_poke(plPos, vpos)) || (plPage && !re_poke(plPage, vpage)) ||
        (pfEnabled && !re_poke(pfEnabled, ven)))
        return (HRESULT)0x80004003;
    return 0;
}

HRESULT RE_THISCALL ts_OnTxSetCursor(re_ITextServices *iface, DWORD aspect, LONG lindex, void *pvAspect, void *ptd,
                                     HDC hdcDraw, HDC hicTargetDev, const RECT *lprcClient, INT x, INT y)
{
    (void)aspect; (void)lindex; (void)pvAspect; (void)ptd; (void)hdcDraw; (void)hicTargetDev;
    text_services *s = ts_from_ts(iface);
    RECT rc = s->editor.user_rect;
    if (lprcClient && !re_peek(lprcClient, &rc)) return (HRESULT)0x80070057;
    bool inside = x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom;
    if (inside) {
        if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxSetCursor)) {
            UI("user32", LoadCursorW, HANDLE (WINAPI *)(HINSTANCE, const WCHAR *));
            HANDLE cur = LoadCursorW_(nullptr, (const WCHAR *)(ULONG_PTR)32513 /* IDC_IBEAM */);
            tt::AppCall app;
            fn(s->host, cur, TRUE);
        }
    }
    return 0;
}

TT_NOSP HRESULT RE_THISCALL ts_TxQueryHitPoint(re_ITextServices *iface, DWORD aspect, LONG lindex, void *pvAspect, void *ptd,
                                       HDC hdcDraw, HDC hicTargetDev, const RECT *lprcClient, INT x, INT y, DWORD *pHitResult)
{
    (void)aspect; (void)lindex; (void)pvAspect; (void)ptd; (void)hdcDraw; (void)hicTargetDev;
    if (!pHitResult || !tt_mem_writable(pHitResult, sizeof(*pHitResult))) return (HRESULT)0x80004003;
    text_services *s = ts_from_ts(iface);
    RECT rc = s->editor.user_rect;
    if (lprcClient && !re_peek(lprcClient, &rc)) return (HRESULT)0x80070057;
    DWORD hit = (x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom) ? 3u /* TXTHITRESULT_HIT */ : 0u /* TXTHITRESULT_NOHIT */;
    return re_poke(pHitResult, hit) ? 0 : (HRESULT)0x80004003;
}

HRESULT RE_THISCALL ts_OnTxInPlaceActivate(re_ITextServices *iface, const RECT *prcClient)
{
    text_services *s = ts_from_ts(iface);
    ts_hold hold(s);
    s->in_place_active = true;
    ts_sync_host_rect(s, prcClient);
    return 0;
}

HRESULT RE_THISCALL ts_OnTxInPlaceDeactivate(re_ITextServices *iface)
{
    text_services *s = ts_from_ts(iface);
    s->in_place_active = false;
    return 0;
}

HRESULT RE_THISCALL ts_OnTxUIActivate(re_ITextServices *iface)
{
    text_services *s = ts_from_ts(iface);
    s->ui_active = true;
    return 0;
}

HRESULT RE_THISCALL ts_OnTxUIDeactivate(re_ITextServices *iface)
{
    text_services *s = ts_from_ts(iface);
    s->ui_active = false;
    return 0;
}

HRESULT RE_THISCALL ts_TxGetText(re_ITextServices *iface, WCHAR **pbstrText)
{
    WCHAR *null_w = nullptr;
    if (!re_poke(pbstrText, null_w)) return (HRESULT)0x80004003; /* E_POINTER */
    text_services *s = ts_from_ts(iface);
    /* Win11 26100: multiline ITextServices::TxGetText includes the final EOP '\r' (0x000D); single-line omits it. */
    std::u16string t = range_text(&s->editor, 0, len(&s->editor) + 1, false, true);
    WCHAR *b = tt_alloc_bstr(t);
    if (!b) return (HRESULT)0x8007000E; /* E_OUTOFMEMORY */
    if (!re_poke(pbstrText, b)) { tt_SysFreeString(b); return (HRESULT)0x80004003; }
    return 0;
}

HRESULT RE_THISCALL ts_TxSetText(re_ITextServices *iface, LPCWSTR pszText)
{
    text_services *s = ts_from_ts(iface);
    ts_hold hold(s);
    {
        doc nd;
        {
            std::u16string t;
            if (pszText) {
                bool oom = false;
                if (!tt_peek_guest_wstr(pszText, t, false, &oom)) return oom ? (HRESULT)0x8007000E : (HRESULT)0x80070057;
            }
            nd = text_doc(&s->editor, t);
        }
        set_document(&s->editor, std::move(nd), false);
    }
    s->editor.modified = false;
    s->editor.dirty = true;
    if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxViewChange)) { tt::AppCall app; fn(s->host, TRUE); }
    if (s->editor.event_mask & ENM_CHANGE) {
        if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxNotify)) {
            struct { DWORD dwChangeType; void *pvCookieData; } cn = { 0, nullptr };
            struct EnmRestore { text_services *s; DWORD during; };
            s->editor.event_mask &= ~(DWORD)ENM_CHANGE;   /* as notify_changed: no re-entrant EN_CHANGE from the handler */
            DWORD during = s->editor.event_mask;
            auto *er = new (std::nothrow) EnmRestore{ s, during };
            {
                tt::UnwindUndo enm_undo(er, [](void *p) {
                    auto *r = static_cast<EnmRestore *>(p);
                    if (!r) return;
                    if (r->s->editor.event_mask == r->during) r->s->editor.event_mask |= ENM_CHANGE;
                    delete r;
                });
                { tt::AppCall app; fn(s->host, EN_CHANGE, &cn); }
                enm_undo.end();
            }
            delete er;
            if (s->editor.event_mask == during) s->editor.event_mask |= ENM_CHANGE;
        }
    }
    return 0;
}

TT_NOSP HRESULT RE_THISCALL ts_TxGetCurTargetX(re_ITextServices *iface, LONG *x)
{
    if (!x || !tt_mem_writable(x, sizeof(*x))) return (HRESULT)0x80004003;
    text_services *s = ts_from_ts(iface);
    POINT pt = pos_of(&s->editor, s->editor.caret);
    LONG val = s->editor.goal_x >= 0 ? s->editor.goal_x : pt.x;
    return re_poke(x, val) ? 0 : (HRESULT)0x80004003;
}

TT_NOSP HRESULT RE_THISCALL ts_TxGetBaseLinePos(re_ITextServices *iface, LONG *x)
{
    if (!x || !tt_mem_writable(x, sizeof(*x))) return (HRESULT)0x80004003;
    text_services *s = ts_from_ts(iface);
    layout(&s->editor);
    LONG val = s->editor.lines.empty() ? 12 : s->editor.lines[0].ascent;
    return re_poke(x, val) ? 0 : (HRESULT)0x80004003;
}

TT_NOSP HRESULT RE_THISCALL ts_TxGetNaturalSize(re_ITextServices *iface, DWORD aspect, HDC hdcDraw, HDC hicTargetDev,
                                        void *ptd, DWORD dwMode, const SIZE *psizelExtent, LONG *pwidth, LONG *pheight)
{
    (void)aspect; (void)hdcDraw; (void)hicTargetDev; (void)ptd; (void)dwMode; (void)psizelExtent;
    LONG in_w = 0, in_h = 0;
    if (!pwidth || !pheight || !tt_mem_writable(pwidth, sizeof(*pwidth)) || !tt_mem_writable(pheight, sizeof(*pheight)) ||
        !re_peek(pwidth, &in_w) || !re_peek(pheight, &in_h))
        return (HRESULT)0x80070057;
    text_services *s = ts_from_ts(iface);
    RECT saved = s->editor.user_rect;
    if (in_w > 0) {
        s->editor.user_rect = { 0, 0, in_w, in_h > 0 ? in_h : 0x7FFF };
        s->editor.use_user_rect = true;
        s->editor.dirty = true;
    }
    layout(&s->editor);
    LONG out_w = s->editor.doc_w, out_h = s->editor.doc_h;
    s->editor.user_rect = saved;
    s->editor.dirty = true;
    return (re_poke(pwidth, out_w) && re_poke(pheight, out_h)) ? 0 : (HRESULT)0x80070057;
}

struct ReDropTarget final : tt::Com<ReDropTarget, tt_tom::IDropTarget_> {
    text_services *ts_;
    bool can_accept_ = false;
    explicit ReDropTarget(text_services *s) : ts_(s) { ts_inner_addref(&ts_->inner_unk); }
    ~ReDropTarget() { ts_inner_release(&ts_->inner_unk); }

    static DWORD pick_effect(DWORD keys, DWORD allowed)
    {
        if ((keys & 0x8u /* MK_CONTROL */) && (allowed & 1u /* DROPEFFECT_COPY */)) return 1u;
        if (allowed & 1u) return 1u;
        if (allowed & 2u /* DROPEFFECT_MOVE */) return 2u;
        return 0u;
    }
    static bool query_fmt(tt_tom::IDataObject_ *d, WORD cf)
    {
        auto *fe = static_cast<tt_tom::FORMATETC_ *>(tt_heap_alloc(sizeof(tt_tom::FORMATETC_), true));
        if (!fe) return false;
        tt::UnwindUndo fe_u(fe, tt_heap_free);
        fe->cfFormat = cf;
        fe->dwAspect = 1 /* DVASPECT_CONTENT */;
        fe->lindex = -1;
        fe->tymed = 1 /* TYMED_HGLOBAL */;
        HRESULT hr;
        { tt::AppCall app; hr = d->QueryGetData(fe); }
        fe_u.end();
        tt_heap_free(fe);
        return hr == 0;
    }
    static void release_stg(tt_tom::STGMEDIUM_ &m)
    {
        if (m.pUnkForRelease && tt_probe_com_iface(m.pUnkForRelease, 3, true)) {
            tt::AppCall app;
            m.pUnkForRelease->Release();
        } else if (m.tymed == 1 /* TYMED_HGLOBAL */ && m.h) {
            tt_GlobalFree(m.h);
        }
        m.tymed = 0; m.h = nullptr; m.pUnkForRelease = nullptr;
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &tt_tom::IID_IDropTarget_ });
    }
    HRESULT WINAPI TT_NOSP DragEnter(tt_tom::IDataObject_ *pDataObj, DWORD grfKeyState, tt_tom::POINTL_, DWORD *pdwEffect) override
    {
        DWORD allowed = 0, zero = 0;
        if (!pdwEffect || !tt_mem_writable(pdwEffect, sizeof(DWORD)) || !re_peek(pdwEffect, &allowed) || !re_poke(pdwEffect, zero))
            return (HRESULT)0x80070057;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(static_cast<tt_tom::IDropTarget_ *>(this));
        can_accept_ = false;
        if (!pDataObj || !tt_probe_com_iface(pDataObj, 6, true)) return (HRESULT)0x80070057;
        if (readonly(&ts_->editor)) return 0;
        bool ok = query_fmt(pDataObj, 13 /* CF_UNICODETEXT */) || query_fmt(pDataObj, 1 /* CF_TEXT */);
        if (!ok && (ts_->editor.text_mode & TM_RICHTEXT)) {
            UINT cf_rtf = rtf_format();
            if (cf_rtf) ok = query_fmt(pDataObj, (WORD)cf_rtf);
        }
        can_accept_ = ok;
        if (ok) {
            DWORD eff = pick_effect(grfKeyState, allowed);
            if (!re_poke(pdwEffect, eff)) return (HRESULT)0x80070057;
        }
        return 0;
    }
    HRESULT WINAPI TT_NOSP DragOver(DWORD grfKeyState, tt_tom::POINTL_, DWORD *pdwEffect) override
    {
        DWORD allowed = 0;
        if (!pdwEffect || !tt_mem_writable(pdwEffect, sizeof(DWORD)) || !re_peek(pdwEffect, &allowed))
            return (HRESULT)0x80070057;
        DWORD eff = (can_accept_ && !readonly(&ts_->editor)) ? pick_effect(grfKeyState, allowed) : 0u;
        return re_poke(pdwEffect, eff) ? 0 : (HRESULT)0x80070057;
    }
    HRESULT WINAPI DragLeave() override { can_accept_ = false; return 0; }
    HRESULT WINAPI Drop(tt_tom::IDataObject_ *pDataObj, DWORD grfKeyState, tt_tom::POINTL_, DWORD *pdwEffect) override
    {
        DWORD allowed = 0, zero = 0;
        if (!pdwEffect || !tt_mem_writable(pdwEffect, sizeof(DWORD)) || !re_peek(pdwEffect, &allowed) || !re_poke(pdwEffect, zero))
            return (HRESULT)0x80070057;
        tt::CallRefs self_ref;
        AddRef();
        self_ref.hold(static_cast<tt_tom::IDropTarget_ *>(this));
        can_accept_ = false;
        if (!pDataObj || !tt_probe_com_iface(pDataObj, 6, true)) return (HRESULT)0x80070057;
        if (readonly(&ts_->editor)) return 0;

        struct DropStage {
            tt_tom::FORMATETC_ fe{};
            tt_tom::STGMEDIUM_ stg{};
            std::string rtf;
            std::u16string text;
        };
        auto *st = new (std::nothrow) DropStage();
        if (!st) return (HRESULT)0x8007000E;
        tt::UnwindUndo st_u(st, [](void *x) { delete static_cast<DropStage *>(x); });
        auto try_get = [&](WORD cf) -> bool {
            memset(&st->fe, 0, sizeof(st->fe));
            memset(&st->stg, 0, sizeof(st->stg));
            st->fe.cfFormat = cf;
            st->fe.dwAspect = 1;
            st->fe.lindex = -1;
            st->fe.tymed = 1 /* TYMED_HGLOBAL */;
            HRESULT hr;
            { tt::AppCall app; hr = pDataObj->GetData(&st->fe, &st->stg); }
            if (hr == 0 && st->stg.tymed == 1 && st->stg.h != nullptr) return true;
            if (hr == 0) release_stg(st->stg);
            return false;
        };

        bool have_text = false;
        if ((ts_->editor.text_mode & TM_RICHTEXT)) {
            UINT cf_rtf = rtf_format();
            if (cf_rtf && try_get((WORD)cf_rtf)) {
                HANDLE g = st->stg.h;
                SIZE_T bytes = tt_GlobalSize(g);
                if (const char *p = static_cast<const char *>(tt_GlobalLock(g))) {
                    size_t rlen = 0;
                    if (tt_safe_strnlen(p, 1, bytes, &rlen) && tt::try_str_reset_resize(st->rtf, rlen)) {
                        if (rlen && !tt_probe_peek_copy(st->rtf.data(), p, rlen)) st->rtf.clear();
                    }
                    tt_GlobalUnlock(g);
                }
                release_stg(st->stg);
            }
        }
        if (st->rtf.empty() && try_get(13 /* CF_UNICODETEXT */)) {
            HANDLE g = st->stg.h;
            SIZE_T bytes = tt_GlobalSize(g);
            if (const char16_t *p = static_cast<const char16_t *>(tt_GlobalLock(g))) {
                size_t wmax = bytes / sizeof(char16_t), wlen = 0;
                if (tt_safe_wcsnlen(reinterpret_cast<const WCHAR *>(p), wmax, &wlen) && tt::try_str_reset_resize(st->text, wlen)) {
                    if (!wlen || tt_probe_peek_copy(st->text.data(), p, wlen * sizeof(char16_t))) have_text = true;
                    else st->text.clear();
                }
                tt_GlobalUnlock(g);
            }
            release_stg(st->stg);
        }
        if (st->rtf.empty() && !have_text && try_get(1 /* CF_TEXT */)) {
            HANDLE g = st->stg.h;
            SIZE_T bytes = tt_GlobalSize(g);
            if (const char *p = static_cast<const char *>(tt_GlobalLock(g))) {
                size_t alen = 0;
                std::string astr;
                if (tt_safe_strnlen(p, 1, bytes, &alen) && tt::try_str_reset_resize(astr, alen)) {
                    if (!alen || tt_probe_peek_copy(astr.data(), p, alen)) {
                        st->text = tt_acp_to_u16(astr);
                        have_text = true;
                    }
                }
                tt_GlobalUnlock(g);
            }
            release_stg(st->stg);
        }

        DWORD out_eff = 0;
        if (!st->rtf.empty() && is_rtf(st->rtf.data(), st->rtf.size())) {
            load_rtf(&ts_->editor, st->rtf.data(), st->rtf.size(), true, true);
            ts_->editor.modified = true;
            out_eff = pick_effect(grfKeyState, allowed);
        } else if (have_text) {
            insert_text(&ts_->editor, st->text, true, false, true);
            out_eff = pick_effect(grfKeyState, allowed);
        }
        st_u.end();
        delete st;
        if (out_eff) {
            (void)re_poke(pdwEffect, out_eff);
            ts_->editor.dirty = true;
            if (auto fn = ts_host_slot(ts_->host, &re_ITextHostVtbl::TxViewChange)) { tt::AppCall app; fn(ts_->host, TRUE); }
        }
        return 0;
    }
};

HRESULT RE_THISCALL ts_TxGetDropTarget(re_ITextServices *iface, void **ppDropTarget)
{
    void *null_p = nullptr;
    if (!re_poke(ppDropTarget, null_p)) return (HRESULT)0x80070057;
    text_services *s = ts_from_ts(iface);
    auto *dt = new (std::nothrow) ReDropTarget(s);
    if (!dt) return (HRESULT)0x8007000E;
    void *res = static_cast<tt_tom::IDropTarget_ *>(dt);
    if (!re_poke(ppDropTarget, res)) { dt->Release(); return (HRESULT)0x80070057; }
    return 0;
}

HRESULT RE_THISCALL ts_OnTxPropertyBitsChange(re_ITextServices *iface, DWORD dwMask, DWORD dwBits)
{
    text_services *s = ts_from_ts(iface);
    ts_hold hold(s);
    s->editor.wl_props = (s->editor.wl_props & ~dwMask) | (dwBits & dwMask);
    if (dwMask & 0x100000 /* TXTBIT_CLIENTRECTCHANGE */) ts_sync_host_rect(s, nullptr);
    if (dwMask & 0x010000 /* TXTBIT_SCROLLBARCHANGE */) {
        if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxGetScrollBars)) {
            DWORD sb = 0;
            HRESULT hr;
            { tt::AppCall app; hr = fn(s->host, &sb); }
            if (hr == 0) {
                s->editor.want_vscroll = (sb & (WS_VSCROLL | ES_AUTOVSCROLL)) != 0;
                s->editor.want_hscroll = (sb & (WS_HSCROLL | ES_AUTOHSCROLL)) != 0;
            }
        }
    }
    s->editor.dirty = true;
    return 0;
}

HRESULT RE_THISCALL ts_TxGetCachedSize(re_ITextServices *iface, DWORD *pdwWidth, DWORD *pdwHeight)
{
    if (!pdwWidth || !pdwHeight || !tt_mem_writable(pdwWidth, sizeof(*pdwWidth)) || !tt_mem_writable(pdwHeight, sizeof(*pdwHeight)))
        return (HRESULT)0x80070057;
    text_services *s = ts_from_ts(iface);
    return (re_poke(pdwWidth, s->cached_w) && re_poke(pdwHeight, s->cached_h)) ? 0 : (HRESULT)0x80070057;
}

const re_ITextServicesVtbl ts_vtbl = {
    ts_qi, ts_addref, ts_release,
    ts_TxSendMessage, ts_TxDraw, ts_TxGetHScroll, ts_TxGetVScroll,
    ts_OnTxSetCursor, ts_TxQueryHitPoint, ts_OnTxInPlaceActivate, ts_OnTxInPlaceDeactivate,
    ts_OnTxUIActivate, ts_OnTxUIDeactivate, ts_TxGetText, ts_TxSetText,
    ts_TxGetCurTargetX, ts_TxGetBaseLinePos, ts_TxGetNaturalSize, ts_TxGetDropTarget,
    ts_OnTxPropertyBitsChange, ts_TxGetCachedSize
};

/* ================================================================== OLE / TOM implementation */

static constexpr HRESULT E_CO_RELEASED = (HRESULT)0x800401FF; /* CO_E_RELEASED */
static constexpr HRESULT E_ACCESS_DENIED_ = (HRESULT)0x80070005;
static constexpr HRESULT E_DISP_UNKNOWNNAME = (HRESULT)0x80020006;

static WINAPI void re_tom_reg(re *e, void *child) { if (e && child) e->tom_children.push_back(child); }
static void re_tom_unreg(re *e, void *child)
{
    if (!e) return;
    auto &v = e->tom_children;
    for (auto it = v.begin(); it != v.end(); ++it)
        if (*it == child) { v.erase(it); break; }
}

/* windowed editors only: notifications may destroy the window (ed goes nullptr, the editor stays); a windowless
 * editor never notifies and lives inside text_services, which its last Release frees */
static inline __attribute__((always_inline)) tt::CtlRef<re> tom_pin(re *e) { return tt::CtlRef<re>(e && !e->windowless ? e : nullptr); }

struct TomChild {
    re *ed = nullptr;
    bool is_range = false;
    explicit TomChild(re *e, bool range = false) : ed(e), is_range(range) { re_tom_reg(e, this); }
    ~TomChild() { re_tom_unreg(ed, this); }
    void detach() { ed = nullptr; }
};

static DWORD tom_sys_lcid()
{
    UI("kernel32", GetSystemDefaultLCID, DWORD (WINAPI *)());
    return GetSystemDefaultLCID_ ? GetSystemDefaultLCID_() : 0x0409u;
}
static void tom_close_doc_file(re *e)
{
    if (!e || e->doc_file == (HANDLE)(INT_PTR)-1 || !e->doc_file) return;
    HANDLE hf = e->doc_file;
    e->doc_file = (HANDLE)(INT_PTR)-1;
    UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
    if (CloseHandle_) CloseHandle_(hf);
}

struct TomVariant {
    WORD vt, r1, r2, r3;
    union {
        LONGLONG llVal; LONG lVal; float fltVal; double dblVal; SHORT boolVal;
        WCHAR *bstrVal; tt::IUnknown *punkVal; void *pdispVal;
        struct { void *pvRecord; void *pRecInfo; } rec;
    };
};
static_assert(sizeof(TomVariant) == (TT_64 ? 24 : 16));
struct TomDispParams { TomVariant *rgvarg; LONG *rgdispidNamedArgs; UINT cArgs, cNamedArgs; };

static bool tom_ascii_ieq(const WCHAR *w, const char *a)
{
    if (!w || !a) return false;
    for (size_t i = 0; i < 64; ++i) {
        WCHAR c = 0;
        if (!re_peek(w + i, &c)) return false;
        unsigned char b = (unsigned char)a[i];
        if (!c && !b) return true;
        if (!c || !b) return false;
        if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + 32);
        if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + 32);
        if (c != b) return false;
    }
    return false;
}

struct TomDispEntry { const char *name; LONG id; };

static HRESULT tom_disp_lookup(const TomDispEntry *tbl, size_t ntbl, WCHAR **names, UINT cnt, LONG *ids)
{
    if (!names || !ids) return E_INVALIDARG;
    if (cnt == 0) return E_INVALIDARG;
    size_t name_bytes = 0, id_bytes = 0;
    if (!tt::checked_mul((size_t)cnt, sizeof(WCHAR *), &name_bytes) ||
        !tt::checked_mul((size_t)cnt, sizeof(LONG), &id_bytes) ||
        !tt_mem_readable(names, name_bytes) || !tt_mem_writable(ids, id_bytes))
        return E_INVALIDARG;
    WCHAR *nm0 = nullptr;
    if (!re_peek(names, &nm0)) return E_INVALIDARG;
    HRESULT hr = S_OK;
    for (UINT i = 0; i < cnt; ++i) {
        LONG out_id = -1;
        if (i == 0 && nm0) {
            for (size_t k = 0; k < ntbl; ++k) {
                if (tom_ascii_ieq(nm0, tbl[k].name)) { out_id = tbl[k].id; break; }
            }
        }
        if (!re_poke(ids + i, out_id)) return E_INVALIDARG;
        if (out_id == -1) hr = E_DISP_UNKNOWNNAME;
    }
    return hr;
}

static HRESULT tom_check_iid_null(const GUID &riid)
{
    const GUID *p = tt_refiid_ptr(riid);
    GUID g{};
    if (!p || !tt_mem_readable(p, sizeof(GUID)) || !tt_probe_peek_copy(&g, p, sizeof(g))) return E_INVALIDARG;
    static const GUID kNull{};
    return (g == kNull) ? S_OK : (HRESULT)0x80020001u /* DISP_E_UNKNOWNINTERFACE */;
}

static bool tom_arg_var(void *dp_void, UINT idx, TomVariant *out)
{
    TomDispParams dp{};
    if (!dp_void || !tt_peek_copy(&dp, dp_void, sizeof(dp))) return false;
    if (idx >= dp.cArgs || !dp.rgvarg) return false;
    size_t total = 0;
    if (!tt::checked_mul((size_t)dp.cArgs, sizeof(TomVariant), &total)) return false;
    UINT slot = dp.cArgs - 1u - idx;
    TomVariant v{};
    if (!tt_peek_copy(&v, dp.rgvarg + slot, sizeof(TomVariant))) return false;
    /* Unwrap 1 level of VT_BYREF | VT_VARIANT, then scalar/BSTR VT_BYREF; leave VT_BYREF set on failure so callers return DISP_E_TYPEMISMATCH */
    if (v.vt == (0x4000u | 12u) /* VT_BYREF | VT_VARIANT */) {
        TomVariant inner{};
        if (v.pdispVal && tt_peek_copy(&inner, v.pdispVal, sizeof(inner))) v = inner;
    }
    if ((v.vt & 0x4000u) && v.vt != (0x4000u | 12u) && v.pdispVal) {
        WORD base = (WORD)(v.vt & ~0x4000u);
        TomVariant d{};
        d.vt = base;
        bool ok = false;
        switch (base) {
        case 16 /* VT_I1 */: case 17 /* VT_UI1 */: ok = tt_peek_copy(&d.lVal, v.pdispVal, 1); break;
        case 2 /* VT_I2 */: case 18 /* VT_UI2 */: case 11 /* VT_BOOL */: ok = tt_peek_copy(&d.boolVal, v.pdispVal, 2); break;
        case 3 /* VT_I4 */: case 19 /* VT_UI4 */: case 22 /* VT_INT */: case 23 /* VT_UINT */: case 4 /* VT_R4 */:
            ok = tt_peek_copy(&d.lVal, v.pdispVal, 4); break;
        case 5 /* VT_R8 */: case 20 /* VT_I8 */: case 21 /* VT_UI8 */:
            ok = tt_peek_copy(&d.llVal, v.pdispVal, 8); break;
        case 8 /* VT_BSTR */: ok = tt_peek_copy(&d.bstrVal, v.pdispVal, sizeof(WCHAR *)); break;
        default: break;
        }
        if (ok) v = d;
    }
    *out = v;
    return true;
}

static bool tom_arg_long(void *dp_void, UINT idx, LONG *out)
{
    TomVariant v{};
    if (!tom_arg_var(dp_void, idx, &v)) return false;
    if (v.vt == 3 /* VT_I4 */ || v.vt == 19 /* VT_UI4 */ || v.vt == 22 /* VT_INT */ || v.vt == 23 /* VT_UINT */) { *out = v.lVal; return true; }
    if (v.vt == 2 /* VT_I2 */) { *out = (SHORT)(v.lVal & 0xFFFF); return true; }
    if (v.vt == 18 /* VT_UI2 */) { *out = (USHORT)(v.lVal & 0xFFFF); return true; }
    if (v.vt == 16 /* VT_I1 */) { *out = (signed char)(v.lVal & 0xFF); return true; }
    if (v.vt == 17 /* VT_UI1 */) { *out = (unsigned char)(v.lVal & 0xFF); return true; }
    if (v.vt == 11 /* VT_BOOL */) { *out = v.boolVal ? -1 : 0; return true; }
    if (v.vt == 4 /* VT_R4 */) { *out = (LONG)v.fltVal; return true; }
    if (v.vt == 5 /* VT_R8 */) { *out = (LONG)v.dblVal; return true; }
    return false;
}

static bool tom_arg_float(void *dp_void, UINT idx, float *out)
{
    TomVariant v{};
    if (!tom_arg_var(dp_void, idx, &v)) return false;
    if (v.vt == 4 /* VT_R4 */) { *out = v.fltVal; return true; }
    if (v.vt == 5 /* VT_R8 */) { *out = (float)v.dblVal; return true; }
    if (v.vt == 3 /* VT_I4 */ || v.vt == 22 /* VT_INT */) { *out = (float)v.lVal; return true; }
    if (v.vt == 19 /* VT_UI4 */ || v.vt == 23 /* VT_UINT */) { *out = (float)(ULONG)v.lVal; return true; }
    if (v.vt == 2 /* VT_I2 */) { *out = (float)(SHORT)(v.lVal & 0xFFFF); return true; }
    if (v.vt == 18 /* VT_UI2 */) { *out = (float)(USHORT)(v.lVal & 0xFFFF); return true; }
    return false;
}

static bool tom_doc_filename(const PROPVARIANT *var, const WCHAR **out)
{
    TomVariant v{};
    if (!var || !tt_peek_copy(&v, var, sizeof(v))) return false;
    if (v.vt == (0x4000u | 12u) /* VT_BYREF | VT_VARIANT */) {
        TomVariant inner{};
        if (!v.pdispVal || !tt_peek_copy(&inner, v.pdispVal, sizeof(inner))) return false;
        v = inner;
    }
    const WCHAR *fname = nullptr;
    if (v.vt == 8 /* VT_BSTR */) {
        fname = v.bstrVal;
    } else if (v.vt == (0x4000u | 8u) /* VT_BYREF | VT_BSTR */) {
        if (!v.pdispVal || !tt_peek_copy(&fname, v.pdispVal, sizeof(fname))) return false;
    } else {
        return false;
    }
    WCHAR ch0 = 0;
    if (!fname || !tt_peek_copy(&ch0, fname, sizeof(ch0)) || !ch0) return false;
    *out = fname;
    return true;
}

static HRESULT tom_ret_long(void *res_void, LONG val)
{
    if (res_void) {
        if (!tt_mem_writable(res_void, sizeof(TomVariant))) return E_INVALIDARG;
        TomVariant v{};
        v.vt = 3 /* VT_I4 */;
        v.lVal = val;
        if (!tt_probe_poke_copy(res_void, &v, sizeof(v))) return E_INVALIDARG;
    }
    return S_OK;
}

static HRESULT tom_ret_float(void *res_void, float val)
{
    if (res_void) {
        if (!tt_mem_writable(res_void, sizeof(TomVariant))) return E_INVALIDARG;
        TomVariant v{};
        v.vt = 4 /* VT_R4 */;
        v.fltVal = val;
        if (!tt_probe_poke_copy(res_void, &v, sizeof(v))) return E_INVALIDARG;
    }
    return S_OK;
}

static HRESULT tom_ret_bstr(void *res_void, WCHAR *bstr)
{
    if (res_void) {
        TomVariant v{};
        v.vt = 8 /* VT_BSTR */;
        v.bstrVal = bstr;
        if (!tt_mem_writable(res_void, sizeof(TomVariant)) || !tt_probe_poke_copy(res_void, &v, sizeof(v))) {
            if (bstr) tt_SysFreeString(bstr);
            return E_INVALIDARG;
        }
    } else if (bstr) {
        tt_SysFreeString(bstr);
    }
    return S_OK;
}

static HRESULT tom_ret_disp(void *res_void, tt::IUnknown *obj)
{
    if (res_void) {
        TomVariant v{};
        v.vt = 9 /* VT_DISPATCH */;
        v.pdispVal = obj;
        if (!tt_mem_writable(res_void, sizeof(TomVariant)) || !tt_probe_poke_copy(res_void, &v, sizeof(v))) {
            if (obj) obj->Release();
            return E_INVALIDARG;
        }
    } else if (obj) {
        obj->Release();
    }
    return S_OK;
}

struct TomTypeComp final : tt::Com<TomTypeComp, tt_tom::ITypeComp_re> {
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_tom::IID_ITypeComp_re }); }
    HRESULT WINAPI TT_NOSP Bind(WCHAR *, ULONG, WORD, tt_tom::ITypeInfo_ **ppTI, int *pDK, void *pBP) override
    {
        tt_tom::ITypeInfo_ *null_ti = nullptr;
        int dk_none = 0 /* DESCKIND_NONE */;
        void *null_bp = nullptr;
        bool ok_ti = ppTI && tt_mem_writable(ppTI, sizeof(*ppTI)) && tt_probe_poke_copy(ppTI, &null_ti, sizeof(null_ti));
        bool ok_dk = pDK && tt_mem_writable(pDK, sizeof(*pDK)) && tt_probe_poke_copy(pDK, &dk_none, sizeof(dk_none));
        bool ok_bp = pBP && tt_mem_writable(pBP, sizeof(void *)) && tt_probe_poke_copy(pBP, &null_bp, sizeof(null_bp));
        if (!ok_ti || !ok_dk || !ok_bp) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP BindType(WCHAR *, ULONG, tt_tom::ITypeInfo_ **ppTI, tt_tom::ITypeComp_re **ppTC) override
    {
        tt_tom::ITypeInfo_ *null_ti = nullptr;
        tt_tom::ITypeComp_re *null_tc = nullptr;
        bool ok_ti = ppTI && tt_mem_writable(ppTI, sizeof(*ppTI)) && tt_probe_poke_copy(ppTI, &null_ti, sizeof(null_ti));
        bool ok_tc = ppTC && tt_mem_writable(ppTC, sizeof(*ppTC)) && tt_probe_poke_copy(ppTC, &null_tc, sizeof(null_tc));
        if (!ok_ti || !ok_tc) return E_POINTER;
        return S_OK;
    }
};

struct TomTypeInfo final : tt::Com<TomTypeInfo, tt_tom::ITypeInfo_> {
    GUID guid_;
    explicit TomTypeInfo(const GUID &g) : guid_(g) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_tom::IID_ITypeInfo }); }
    const char16_t *iface_name() const
    {
        if (guid_ == tt_tom::IID_ITextDocument) return u"ITextDocument";
        if (guid_ == tt_tom::IID_ITextSelection) return u"ITextSelection";
        if (guid_ == tt_tom::IID_ITextRange) return u"ITextRange";
        if (guid_ == tt_tom::IID_ITextFont) return u"ITextFont";
        if (guid_ == tt_tom::IID_ITextPara) return u"ITextPara";
        if (guid_ == tt_tom::IID_ITextStoryRanges) return u"ITextStoryRanges";
        return u"IDispatch";
    }
    HRESULT WINAPI GetTypeAttr(tt_tom::TYPEATTR_ **pp) override
    {
        if (!tt_probe_out_ptr(reinterpret_cast<void **>(pp))) return E_INVALIDARG;
        auto *a = (tt_tom::TYPEATTR_ *)tt_heap_alloc(sizeof(tt_tom::TYPEATTR_), true);
        if (!a) return E_OUTOFMEMORY;
        a->guid = guid_;
        a->typekind = 4; /* TKIND_DISPATCH */
        if (!tt_probe_poke_copy(pp, &a, sizeof(a))) { tt_heap_free(a); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(void **pp) override
    {
        if (!tt_probe_out_ptr(pp)) return E_INVALIDARG;
        auto *tc = new (std::nothrow) TomTypeComp();
        if (!tc) return E_OUTOFMEMORY;
        void *res = tc;
        if (!tt_probe_poke_copy(pp, &res, sizeof(res))) { tc->Release(); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetFuncDesc(UINT, void **pp) override { void *z = nullptr; if (pp) (void)re_poke(pp, z); return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI TT_NOSP GetVarDesc(UINT, void **pp) override { void *z = nullptr; if (pp) (void)re_poke(pp, z); return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI TT_NOSP GetNames(LONG, WCHAR **, UINT, UINT *cnt) override { UINT z = 0; if (cnt) (void)re_poke(cnt, z); return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI TT_NOSP GetRefTypeOfImplType(UINT, DWORD *h) override { DWORD z = 0; if (h) (void)re_poke(h, z); return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI TT_NOSP GetImplTypeFlags(UINT, int *f) override { int z = 0; if (f) (void)re_poke(f, z); return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI TT_NOSP GetIDsOfNames(WCHAR **names, UINT cnt, LONG *ids) override
    {
        if (!names || !ids) return E_INVALIDARG;
        size_t name_bytes = 0, id_bytes = 0;
        if (!tt::checked_mul((size_t)cnt, sizeof(WCHAR *), &name_bytes) ||
            !tt::checked_mul((size_t)cnt, sizeof(LONG), &id_bytes) ||
            (cnt && (!tt_mem_readable(names, name_bytes) || !tt_mem_writable(ids, id_bytes))))
            return E_INVALIDARG;
        LONG neg1 = -1;
        for (UINT i = 0; i < cnt; i++) if (!re_poke(ids + i, neg1)) return E_INVALIDARG;
        return E_DISP_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(void *inst, LONG memid, WORD flags, void *dp, void *res, void *ei, UINT *argerr) override
    {
        if (!inst || !tt_probe_com_iface(inst, 7, true)) return E_INVALIDARG;
        auto *disp = static_cast<tt_tom::IDispatch_ *>(inst);
        auto *gk = (GUID *)tt_heap_alloc(sizeof(GUID), true);
        if (!gk) return E_OUTOFMEMORY;
        tt::SelfPin<TomTypeInfo> self_pin(this);
        HRESULT hr = E_FAIL;
        {
            tt::UnwindUndo gk_undo(gk, tt_heap_free);
            tt::AppCall app;
            hr = disp->Invoke(memid, *gk, 0, flags, dp, res, ei, argerr);
        }
        tt_heap_free(gk);
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetDocumentation(LONG memid, WCHAR **a, WCHAR **b, DWORD *c, WCHAR **d) override
    {
        if (a && !tt_probe_out_ptr(reinterpret_cast<void **>(a))) return E_POINTER;
        if (b && !tt_probe_out_ptr(reinterpret_cast<void **>(b))) return E_POINTER;
        DWORD zc = 0;
        if (c && (!tt_mem_writable(c, sizeof(*c)) || !tt_probe_poke_copy(c, &zc, sizeof(zc)))) return E_POINTER;
        if (d && !tt_probe_out_ptr(reinterpret_cast<void **>(d))) return E_POINTER;
        if (memid != -1) return (HRESULT)0x8002802Bu;
        if (a) {
            constexpr size_t kMaxBstrChars = (UINT32_MAX - 6u) / 2u;
            const char16_t *nm = iface_name();
            size_t len = 0; while (nm[len]) ++len;
            if (len > kMaxBstrChars) return E_OUTOFMEMORY;
            WCHAR *bs = tt_alloc_bstr((const WCHAR *)nm, len);
            if (!bs) return E_OUTOFMEMORY;
            if (!tt_probe_poke_copy(a, &bs, sizeof(bs))) { tt_SysFreeString(bs); return E_POINTER; }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetDllEntry(LONG, int, WCHAR **a, WCHAR **b, WORD *c) override { WCHAR *zw = nullptr; WORD zc = 0; if (a) (void)re_poke(a, zw); if (b) (void)re_poke(b, zw); if (c) (void)re_poke(c, zc); return (HRESULT)0x800288BDu; }
    HRESULT WINAPI TT_NOSP GetRefTypeInfo(DWORD, tt_tom::ITypeInfo_ **pp) override { tt_tom::ITypeInfo_ *z = nullptr; if (pp) (void)re_poke(pp, z); return (HRESULT)0x8002802Bu; }
    HRESULT WINAPI TT_NOSP AddressOfMember(LONG, int, void **pp) override { void *z = nullptr; if (pp) (void)re_poke(pp, z); return (HRESULT)0x800288BDu; }
    HRESULT WINAPI TT_NOSP CreateInstance(tt::IUnknown *, const GUID &, void **pp) override { void *z = nullptr; if (pp) (void)re_poke(pp, z); return (HRESULT)0x800288BDu; }
    HRESULT WINAPI TT_NOSP GetMops(LONG memid, WCHAR **b) override { WCHAR *z = nullptr; if (!re_poke(b, z)) return E_INVALIDARG; return memid == -1 ? S_OK : (HRESULT)0x8002802Bu; }
    HRESULT WINAPI TT_NOSP GetContainingTypeLib(void **tl, UINT *i) override { void *zt = nullptr; UINT zi = 0; if (tl) (void)re_poke(tl, zt); if (i) (void)re_poke(i, zi); return (HRESULT)0x8002802Bu; }
    void WINAPI ReleaseTypeAttr(tt_tom::TYPEATTR_ *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(void *) override {}
    void WINAPI ReleaseVarDesc(void *) override {}
};

static HRESULT tom_get_typeinfo(const GUID &g, UINT idx, tt_tom::ITypeInfo_ **pp)
{
    tt_tom::ITypeInfo_ *z = nullptr;
    if (!pp || !tt_mem_writable(pp, sizeof(*pp)) || !tt_probe_poke_copy(pp, &z, sizeof(z))) return E_POINTER;
    if (idx != 0) return (HRESULT)0x8002000B; /* DISP_E_BADINDEX */
    tt_tom::ITypeInfo_ *ti = new (std::nothrow) TomTypeInfo(g);
    if (!ti) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(pp, &ti, sizeof(ti))) { ti->Release(); return E_POINTER; }
    return S_OK;
}

/* IOleClientSite + IOleWindow + IOleInPlaceSite (separate object returned by IRichEditOle::GetClientSite) */
struct ClientSiteInPlace final : tt_tom::IOleInPlaceSite_ {
    tt::IUnknown *owner;
    TomChild *child;
    ClientSiteInPlace(tt::IUnknown *o, TomChild *c) : owner(o), child(c) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
    ULONG WINAPI AddRef() override { return owner->AddRef(); }
    ULONG WINAPI Release() override { return owner->Release(); }
    HRESULT WINAPI GetWindow(HWND *phwnd) override
    {
        if (!phwnd) return E_INVALIDARG;
        *phwnd = child->ed ? child->ed->hwnd : nullptr;
        return S_OK;
    }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return S_OK; }
    HRESULT WINAPI CanInPlaceActivate() override { return S_OK; }
    HRESULT WINAPI OnInPlaceActivate() override { return S_OK; }
    HRESULT WINAPI OnUIActivate() override { return S_OK; }
    HRESULT WINAPI GetWindowContext(void **frame, void **doc, RECT *pos, RECT *clip, void *info) override
    {
        void *null_ptr = nullptr;
        if (frame && tt_mem_writable(frame, sizeof(*frame))) (void)tt_probe_poke_copy(frame, &null_ptr, sizeof(null_ptr));
        if (doc && tt_mem_writable(doc, sizeof(*doc))) (void)tt_probe_poke_copy(doc, &null_ptr, sizeof(null_ptr));
        RECT rc{ 0, 0, 0, 0 };
        if (child->ed && child->ed->hwnd) {
            UI("user32", GetClientRect, BOOL (WINAPI *)(HWND, RECT *));
            if (GetClientRect_) GetClientRect_(child->ed->hwnd, &rc);
        }
        if (pos && tt_mem_writable(pos, sizeof(*pos))) (void)tt_probe_poke_copy(pos, &rc, sizeof(rc));
        if (clip && tt_mem_writable(clip, sizeof(*clip))) (void)tt_probe_poke_copy(clip, &rc, sizeof(rc));
        UINT cb = 0;
        if (info && tt_mem_readable(info, sizeof(UINT)) && tt_probe_peek_copy(&cb, info, sizeof(cb))) {
            struct OLEINPLACEFRAMEINFO_re { UINT cb; BOOL fMDIApp; HWND hwndFrame; HANDLE haccel; UINT cAccelEntries; };
            if (cb >= sizeof(OLEINPLACEFRAMEINFO_re) && tt_mem_writable(info, sizeof(OLEINPLACEFRAMEINFO_re))) {
                OLEINPLACEFRAMEINFO_re fi{};
                fi.cb = cb;
                fi.hwndFrame = child->ed ? child->ed->hwnd : nullptr;
                (void)tt_probe_poke_copy(info, &fi, sizeof(fi));
            }
        }
        return S_OK;
    }
    HRESULT WINAPI Scroll(SIZE ext) override
    {
        if (child->ed) {
            child->ed->xscroll = std::max(0, child->ed->xscroll + (int)ext.cx);
            child->ed->yscroll = std::max(0, child->ed->yscroll + (int)ext.cy);
            child->ed->dirty = true;
        }
        return S_OK;
    }
    HRESULT WINAPI OnUIDeactivate(BOOL) override { return S_OK; }
    HRESULT WINAPI OnInPlaceDeactivate() override { return S_OK; }
    HRESULT WINAPI DiscardUndoState() override { return S_OK; }
    HRESULT WINAPI DeactivateAndUndo() override { return S_OK; }
    HRESULT WINAPI OnPosRectChange(const RECT *) override { return S_OK; }
};

struct ClientSite final : tt::Com<ClientSite, tt_tom::IOleClientSite_>, TomChild {
    ClientSiteInPlace inplace;
    explicit ClientSite(re *e) : TomChild(e), inplace(static_cast<tt_tom::IOleClientSite_ *>(this), this) {}
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        void *z = nullptr;
        if (!re_poke(out, z)) return E_POINTER;
        GUID g{};
        if (!re_peek(tt_refiid_ptr(iid), &g)) return E_POINTER;
        if (g == tt_tom::IID_IOleWindow || g == tt_tom::IID_IOleInPlaceSite) {
            void *ip = static_cast<tt_tom::IOleInPlaceSite_ *>(&inplace);
            if (!re_poke(out, ip)) return E_POINTER;
            AddRef();
            return S_OK;
        }
        return qi(g, out, { &tt_tom::IID_IOleClientSite });
    }
    HRESULT WINAPI SaveObject() override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetMoniker(DWORD, DWORD, void **ppmk) override { void *z = nullptr; if (ppmk) (void)re_poke(ppmk, z); return E_NOTIMPL; }
    HRESULT WINAPI TT_NOSP GetContainer(void **pp) override { void *z = nullptr; if (pp) (void)re_poke(pp, z); return (HRESULT)0x80004002; /* E_NOINTERFACE */ }
    HRESULT WINAPI ShowObject() override { return S_OK; }
    HRESULT WINAPI OnShowWindow(BOOL) override { return S_OK; }
    HRESULT WINAPI RequestNewObjectLayout() override
    {
        if (ed) { ed->dirty = true; layout(ed); }
        return S_OK;
    }
};

bool tom_valid_f(float v) { return std::isfinite(v) && v >= -1e6f && v <= 1e6f; }

struct TomRange;
static void tom_range_addref(TomRange *r);
static void tom_range_release(TomRange *r);
static void tom_range_bounds(const TomRange *r, LONG &lo, LONG &hi, bool &is_sel);

enum : uint32_t {
    TF_ALLCAPS = 1u << 0, TF_ANIM = 1u << 1, TF_BACKCOLOR = 1u << 2, TF_BOLD = 1u << 3,
    TF_EMBOSS = 1u << 4, TF_FORECOLOR = 1u << 5, TF_HIDDEN = 1u << 6, TF_IMPRINT = 1u << 7,
    TF_ITALIC = 1u << 8, TF_KERNING = 1u << 9, TF_LANG = 1u << 10, TF_NAME = 1u << 11,
    TF_OUTLINE = 1u << 12, TF_POSITION = 1u << 13, TF_PROTECTED = 1u << 14, TF_SHADOW = 1u << 15,
    TF_SIZE = 1u << 16, TF_SMALLCAPS = 1u << 17, TF_SPACING = 1u << 18, TF_STRIKE = 1u << 19,
    TF_SUBSCRIPT = 1u << 20, TF_SUPERSCRIPT = 1u << 21, TF_UNDERLINE = 1u << 22, TF_WEIGHT = 1u << 23,
    TF_STYLE = 1u << 24,
};

static void tom_apply_cf_bits(CF &dst, const CF &src, uint32_t mask)
{
    auto copy_eff = [&](uint32_t bit, DWORD eff) {
        if (mask & bit) dst.effects = (dst.effects & ~eff) | (src.effects & eff);
    };
    copy_eff(TF_ALLCAPS, CFE_ALLCAPS);
    copy_eff(TF_BOLD, CFE_BOLD);
    copy_eff(TF_EMBOSS, CFE_EMBOSS);
    copy_eff(TF_HIDDEN, CFE_HIDDEN);
    copy_eff(TF_IMPRINT, CFE_IMPRINT);
    copy_eff(TF_ITALIC, CFE_ITALIC);
    copy_eff(TF_OUTLINE, CFE_OUTLINE);
    copy_eff(TF_PROTECTED, CFE_PROTECTED);
    copy_eff(TF_SHADOW, CFE_SHADOW);
    copy_eff(TF_SMALLCAPS, CFE_SMALLCAPS);
    copy_eff(TF_STRIKE, CFE_STRIKEOUT);
    copy_eff(TF_SUBSCRIPT, CFE_SUBSCRIPT);
    copy_eff(TF_SUPERSCRIPT, CFE_SUPERSCRIPT);
    copy_eff(TF_UNDERLINE, CFE_UNDERLINE);
    if (mask & TF_BACKCOLOR) {
        dst.effects = (dst.effects & ~(DWORD)CFE_AUTOBACKCOLOR) | (src.effects & CFE_AUTOBACKCOLOR);
        dst.back = src.back;
    }
    if (mask & TF_FORECOLOR) {
        dst.effects = (dst.effects & ~(DWORD)CFE_AUTOCOLOR) | (src.effects & CFE_AUTOCOLOR);
        dst.color = src.color;
    }
    if (mask & TF_KERNING) dst.kerning = src.kerning;
    if (mask & TF_LANG) dst.lcid = src.lcid;
    if (mask & TF_NAME) dst.face = src.face;
    if (mask & TF_POSITION) dst.offset = src.offset;
    if (mask & TF_SIZE) dst.height = src.height;
    if (mask & TF_SPACING) dst.spacing = src.spacing;
    if (mask & TF_UNDERLINE) dst.ultype = (src.effects & CFE_UNDERLINE) ? (src.ultype ? src.ultype : 1) : 0;
    if (mask & TF_WEIGHT) {
        dst.weight = src.weight;
        if (src.weight >= 700) dst.effects |= CFE_BOLD; else dst.effects &= ~(DWORD)CFE_BOLD;
    } else if (mask & TF_BOLD) {
        dst.weight = (src.effects & CFE_BOLD) ? 700 : 400;
    }
}

static void tom_write_range_cf(re *ed, LONG lo, LONG hi, bool is_sel, const CF &src, uint32_t mask)
{
    if (!ed || !mask) return;
    int n = len(ed);
    if (lo < hi && lo < n) {
        int rhi = std::min<int>((int)hi, n);
        for (int i = (int)lo; i < rhi; i++) {
            CF c = ed->d.char_cf(i);
            tom_apply_cf_bits(c, src, mask);
            ed->d.cf[(size_t)i] = ed->d.cf_index(c);
        }
        if (hi > n) {
            CF c = ed->d.char_cf(n);
            tom_apply_cf_bits(c, src, mask);
            ed->d.end_cf = ed->d.cf_index(c);
        }
    } else if (is_sel) {
        tom_apply_cf_bits(ed->ins_cf, src, mask);
        if (n == 0) {
            CF c = ed->d.char_cf(0);
            tom_apply_cf_bits(c, src, mask);
            ed->d.end_cf = ed->d.cf_index(c);
        }
    }
    ed->dirty = true;
    ed->modified = true;
}

struct TomFont final : tt::Com<TomFont, tt_tom::ITextFont_>, TomChild {
    TomRange *parent_range = nullptr;
    CF cf;
    bool detached = false;
    bool caching = false;
    bool apply_later = false;
    uint32_t defined_mask = ~0u;
    uint32_t dirty_mask = 0;
    LONG style = 0, anim = 0;
    TomFont(re *e, TomRange *pr, const CF &c, bool det = false)
        : TomChild(det ? nullptr : e), parent_range(det ? nullptr : pr), cf(c), detached(det)
    {
        if (parent_range) tom_range_addref(parent_range);
        if (!cf.face) cf.face = intern(u"System");
        if (cf.lcid == 0x409) cf.lcid = tom_sys_lcid();
    }
    ~TomFont()
    {
        if (parent_range) { TomRange *pr = parent_range; parent_range = nullptr; tom_range_release(pr); }
    }
    bool live() const { return detached || ed != nullptr; }
    WINAPI void snapshot_live(CF &out_cf, uint32_t &out_def) const
    {
        if (detached || !ed || !parent_range || caching || apply_later) {
            out_cf = cf;
            out_def = defined_mask;
            return;
        }
        LONG lo = 0, hi = 0; bool is_sel = false;
        tom_range_bounds(parent_range, lo, hi, is_sel);
        int n = len(ed);
        out_def = ~0u;
        if (lo >= hi || lo >= n) {
            out_cf = (lo < n) ? ed->d.char_cf((int)lo) : (is_sel ? ed->ins_cf : ed->d.char_cf(n));
        } else {
            int rhi = std::min<int>((int)hi, n);
            out_cf = ed->d.char_cf((int)lo);
            DWORD diff = 0;
            for (int i = (int)lo + 1; i < rhi; i++) diff |= cf_diff(out_cf, ed->d.char_cf(i));
            if (diff & CFM_ALLCAPS) out_def &= ~TF_ALLCAPS;
            if (diff & CFM_BACKCOLOR) out_def &= ~TF_BACKCOLOR;
            if (diff & CFM_BOLD) out_def &= ~TF_BOLD;
            if (diff & CFM_EMBOSS) out_def &= ~TF_EMBOSS;
            if (diff & CFM_COLOR) out_def &= ~TF_FORECOLOR;
            if (diff & CFM_HIDDEN) out_def &= ~TF_HIDDEN;
            if (diff & CFM_IMPRINT) out_def &= ~TF_IMPRINT;
            if (diff & CFM_ITALIC) out_def &= ~TF_ITALIC;
            if (diff & 0x00100000 /* CFM_KERNING */) out_def &= ~TF_KERNING;
            if (diff & CFM_LCID) out_def &= ~TF_LANG;
            /* Win11 richole.c:2967-3004: ITextFont::GetName returns first-char face on mixed ranges, never tomUndefined */
            if (diff & CFM_OUTLINE) out_def &= ~TF_OUTLINE;
            if (diff & CFM_OFFSET) out_def &= ~TF_POSITION;
            if (diff & CFM_PROTECTED) out_def &= ~TF_PROTECTED;
            if (diff & CFM_SHADOW) out_def &= ~TF_SHADOW;
            if (diff & CFM_SIZE) out_def &= ~TF_SIZE;
            if (diff & CFM_SMALLCAPS) out_def &= ~TF_SMALLCAPS;
            if (diff & 0x00200000 /* CFM_SPACING */) out_def &= ~TF_SPACING;
            if (diff & CFM_STRIKEOUT) out_def &= ~TF_STRIKE;
            if (diff & CFM_SUBSCRIPT) out_def &= ~(TF_SUBSCRIPT | TF_SUPERSCRIPT);
            if (diff & (CFM_UNDERLINE | CFM_UNDERLINETYPE)) out_def &= ~TF_UNDERLINE;
            if (diff & CFM_WEIGHT) out_def &= ~TF_WEIGHT;
        }
        if (!out_cf.face) out_cf.face = intern(u"System");
        if (out_cf.lcid == 0x409) out_cf.lcid = tom_sys_lcid();
    }
    WINAPI void commit(uint32_t mask)
    {
        defined_mask |= mask;
        if (detached || !ed || !parent_range) return;
        if (apply_later) { dirty_mask |= mask; return; }
        std::vector<re_ole_item> dead;
        LONG lo = 0, hi = 0; bool is_sel = false;
        tom_range_bounds(parent_range, lo, hi, is_sel);
        int rlo = std::clamp((int)lo, 0, len(ed)), rhi = std::clamp((int)hi, rlo, len(ed));
        push_undo_range(ed, rlo, rhi, rhi - rlo, false, &dead);
        tom_write_range_cf(ed, lo, hi, is_sel, cf, mask);
        re_ole_release_items(dead);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_tom::IID_ITextFont, &tt_tom::IID_IDispatch }); }
    HRESULT WINAPI TT_NOSP GetTypeInfoCount(UINT *pct) override { UINT v = 1; if (!pct || !tt_mem_writable(pct, sizeof(*pct)) || !tt_probe_poke_copy(pct, &v, sizeof(v))) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, DWORD, tt_tom::ITypeInfo_ **pp) override { return tom_get_typeinfo(tt_tom::IID_ITextFont, i, pp); }
    HRESULT WINAPI TT_NOSP GetIDsOfNames(const GUID &riid, WCHAR **names, UINT cnt, DWORD, LONG *ids) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        static const TomDispEntry k_tf[] = {
            { "Bold", 1 }, { "Italic", 2 }, { "Underline", 3 }, { "StrikeThrough", 4 },
            { "Size", 5 }, { "Name", 6 }, { "ForeColor", 7 }, { "BackColor", 8 }, { "Weight", 9 }
        };
        return tom_disp_lookup(k_tf, sizeof(k_tf) / sizeof(k_tf[0]), names, cnt, ids);
    }
    HRESULT WINAPI Invoke(LONG id, const GUID &riid, DWORD, WORD flags, void *dp, void *res, void *, UINT *) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        bool is_put = (flags & (4 | 8)) != 0;
        LONG lv = 0; float fv = 0.0f; HRESULT hr = S_OK;
        switch (id) {
        case 1: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetBold(lv) : (HRESULT)0x80020005u) : ((hr = GetBold(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 2: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetItalic(lv) : (HRESULT)0x80020005u) : ((hr = GetItalic(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 3: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetUnderline(lv) : (HRESULT)0x80020005u) : ((hr = GetUnderline(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 4: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetStrikeThrough(lv) : (HRESULT)0x80020005u) : ((hr = GetStrikeThrough(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 5: return is_put ? (tom_arg_float(dp, 0, &fv) ? SetSize(fv) : (HRESULT)0x80020005u) : ((hr = GetSize(&fv)) < 0 ? hr : tom_ret_float(res, fv));
        case 6: {
            if (is_put) {
                TomVariant v{};
                if (!tom_arg_var(dp, 0, &v)) return (HRESULT)0x8002000Eu;
                if (v.vt != 8) return (HRESULT)0x80020005u;
                return SetName(v.bstrVal);
            }
            WCHAR *b = nullptr;
            hr = GetName(&b);
            return hr < 0 ? hr : tom_ret_bstr(res, b);
        }
        case 7: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetForeColor(lv) : (HRESULT)0x80020005u) : ((hr = GetForeColor(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 8: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetBackColor(lv) : (HRESULT)0x80020005u) : ((hr = GetBackColor(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 9: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetWeight(lv) : (HRESULT)0x80020005u) : ((hr = GetWeight(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        default: return (HRESULT)0x80020003u /* DISP_E_MEMBERNOTFOUND */;
        }
    }
    HRESULT WINAPI GetDuplicate(tt_tom::ITextFont_ **f) override
    {
        tt_tom::ITextFont_ *z = nullptr;
        if (!re_poke(f, z)) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        auto *dup = new (std::nothrow) TomFont(nullptr, nullptr, snap, true);
        if (!dup) return E_OUTOFMEMORY;
        dup->defined_mask = dmask;
        dup->style = style; dup->anim = anim;
        tt_tom::ITextFont_ *iface = dup;
        if (!re_poke(f, iface)) { dup->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI SetDuplicate(tt_tom::ITextFont_ *f) override
    {
        if (!f) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP CanChange(LONG *pb) override { if (!live()) return E_CO_RELEASED; LONG v = -1; if (pb && !re_poke(pb, v)) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI TT_NOSP IsEqual(tt_tom::ITextFont_ *f, LONG *pb) override
    {
        if (!live()) return E_CO_RELEASED;
        if (!f) { LONG z = 0; if (pb) (void)re_poke(pb, z); return E_INVALIDARG; }
        LONG v = (f == static_cast<tt_tom::ITextFont_ *>(this)) ? -1 : 0;
        if (pb && !re_poke(pb, v)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Reset(LONG val) override
    {
        if (!live()) return E_CO_RELEASED;
        if (val == 11 /* tomUseTwips */ || val == 10 /* tomUsePoints */) return E_INVALIDARG;
        if (val == -9999999 /* tomUndefined */) {
            if (!detached) return E_INVALIDARG;
            defined_mask = 0;
            return S_OK;
        }
        if (val == -9999996 /* tomDefault */) {
            cf = detached ? CF() : (ed ? ed->def_cf : CF());
            if (!cf.face) cf.face = intern(u"System");
            cf.lcid = tom_sys_lcid();
            style = 0; anim = 0;
            defined_mask = ~0u;
            if (!detached) commit(~0u);
            return S_OK;
        }
        if (val == 3 /* tomCacheParms */) {
            if (!detached && !caching && !apply_later) snapshot_live(cf, defined_mask);
            caching = true;
            return S_OK;
        }
        if (val == 2 /* tomTrackParms */) {
            caching = false;
            return S_OK;
        }
        if (val == 1 /* tomApplyLater */) {
            if (!detached && !apply_later) snapshot_live(cf, defined_mask);
            apply_later = true;
            dirty_mask = 0;
            return S_OK;
        }
        if (val == 0 /* tomApplyNow */) {
            if (!detached && apply_later) {
                uint32_t dm = dirty_mask;
                apply_later = false;
                dirty_mask = 0;
                if (dm) commit(dm);
            }
            return S_OK;
        }
        return E_INVALIDARG;
    }
    HRESULT get_eff(DWORD bit, uint32_t tf_bit, LONG *v) const
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        LONG out = !(dmask & tf_bit) ? -9999999 : ((snap.effects & bit) ? -1 : 0);
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT set_eff(DWORD bit, uint32_t tf_bit, LONG v)
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999 /* tomUndefined */) return S_OK;
        if (!detached && !caching && !apply_later) snapshot_live(cf, defined_mask);
        if (v == -1) cf.effects |= bit;
        else if (v == 0) cf.effects &= ~bit;
        else if (v == -9999998 /* tomToggle */) cf.effects ^= bit;
        else return E_INVALIDARG;
        if (bit == CFE_BOLD) cf.weight = (cf.effects & CFE_BOLD) ? 700 : 400;
        commit(tf_bit);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStyle(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; LONG out = (defined_mask & TF_STYLE) ? style : -9999999; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetStyle(LONG v) override { if (!live()) return E_CO_RELEASED; if (v == -9999999) return S_OK; style = v; defined_mask |= TF_STYLE; return S_OK; }
    HRESULT WINAPI TT_NOSP GetAllCaps(LONG *v) override { return get_eff(CFE_ALLCAPS, TF_ALLCAPS, v); }
    HRESULT WINAPI SetAllCaps(LONG v) override { return set_eff(CFE_ALLCAPS, TF_ALLCAPS, v); }
    HRESULT WINAPI TT_NOSP GetAnimation(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; LONG out = (defined_mask & TF_ANIM) ? anim : -9999999; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetAnimation(LONG v) override { if (!live()) return E_CO_RELEASED; if (v == -9999999) return S_OK; if (v < 0 || v > 6) return E_INVALIDARG; anim = v; defined_mask |= TF_ANIM; return S_OK; }
    HRESULT WINAPI TT_NOSP GetBackColor(LONG *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        LONG out = !(dmask & TF_BACKCOLOR) ? -9999999 : ((snap.effects & CFE_AUTOBACKCOLOR) ? -9999997 : (LONG)snap.back);
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetBackColor(LONG v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999) return S_OK;
        if (v == -9999997) cf.effects |= CFE_AUTOBACKCOLOR;
        else { cf.effects &= ~CFE_AUTOBACKCOLOR; cf.back = (COLORREF)v; }
        commit(TF_BACKCOLOR);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetBold(LONG *v) override { return get_eff(CFE_BOLD, TF_BOLD, v); }
    HRESULT WINAPI SetBold(LONG v) override { return set_eff(CFE_BOLD, TF_BOLD, v); }
    HRESULT WINAPI TT_NOSP GetEmboss(LONG *v) override { return get_eff(CFE_EMBOSS, TF_EMBOSS, v); }
    HRESULT WINAPI SetEmboss(LONG v) override { return set_eff(CFE_EMBOSS, TF_EMBOSS, v); }
    HRESULT WINAPI TT_NOSP GetForeColor(LONG *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        LONG out = !(dmask & TF_FORECOLOR) ? -9999999 : ((snap.effects & CFE_AUTOCOLOR) ? -9999997 : (LONG)snap.color);
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetForeColor(LONG v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999) return S_OK;
        if (v == -9999997) cf.effects |= CFE_AUTOCOLOR;
        else { cf.effects &= ~CFE_AUTOCOLOR; cf.color = (COLORREF)v; }
        commit(TF_FORECOLOR);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetHidden(LONG *v) override { return get_eff(CFE_HIDDEN, TF_HIDDEN, v); }
    HRESULT WINAPI SetHidden(LONG v) override { return set_eff(CFE_HIDDEN, TF_HIDDEN, v); }
    HRESULT WINAPI TT_NOSP GetEngrave(LONG *v) override { return get_eff(CFE_IMPRINT, TF_IMPRINT, v); }
    HRESULT WINAPI SetEngrave(LONG v) override { return set_eff(CFE_IMPRINT, TF_IMPRINT, v); }
    HRESULT WINAPI TT_NOSP GetItalic(LONG *v) override { return get_eff(CFE_ITALIC, TF_ITALIC, v); }
    HRESULT WINAPI SetItalic(LONG v) override { return set_eff(CFE_ITALIC, TF_ITALIC, v); }
    HRESULT WINAPI TT_NOSP GetKerning(float *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        float out = (dmask & TF_KERNING) ? ((float)snap.kerning / 20.0f) : -9999999.0f;
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetKerning(float v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999.0f) return S_OK;
        if (!tom_valid_f(v) || !(v >= 0.0f)) return E_INVALIDARG;
        cf.kerning = (uint16_t)std::clamp(v * 20.0f + 0.5f, 0.0f, 65535.0f);
        commit(TF_KERNING);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetLanguageID(LONG *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        LONG out = (dmask & TF_LANG) ? (LONG)snap.lcid : -9999999;
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetLanguageID(LONG v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999) return S_OK;
        cf.lcid = (uint32_t)v;
        commit(TF_LANG);
        return S_OK;
    }
    HRESULT WINAPI GetName(WCHAR **v) override
    {
        WCHAR *z = nullptr;
        if (!re_poke(v, z)) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        std::u16string nm = (dmask & TF_NAME) ? interned(snap.face) : std::u16string();
        WCHAR *bs = tt_alloc_bstr(nm);
        if (!bs) return E_OUTOFMEMORY;
        if (!re_poke(v, bs)) { tt_SysFreeString(bs); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI SetName(WCHAR *v) override
    {
        if (!live()) return E_CO_RELEASED;
        size_t n = 0;
        std::u16string s;
        if (!v || !tt_peek_len(v, &n) || !re_peek_u16_s(v, n, s)) return E_INVALIDARG;
        cf.face = intern(s);
        commit(TF_NAME);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetOutline(LONG *v) override { return get_eff(CFE_OUTLINE, TF_OUTLINE, v); }
    HRESULT WINAPI SetOutline(LONG v) override { return set_eff(CFE_OUTLINE, TF_OUTLINE, v); }
    HRESULT WINAPI TT_NOSP GetPosition(float *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        float out = (dmask & TF_POSITION) ? ((float)snap.offset / 20.0f) : -9999999.0f;
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetPosition(float v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999.0f) return S_OK;
        if (!tom_valid_f(v)) return E_INVALIDARG;
        cf.offset = (int32_t)(v >= 0.0f ? (v * 20.0f + 0.5f) : (v * 20.0f - 0.5f));
        commit(TF_POSITION);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetProtected(LONG *v) override { return get_eff(CFE_PROTECTED, TF_PROTECTED, v); }
    HRESULT WINAPI SetProtected(LONG v) override { return set_eff(CFE_PROTECTED, TF_PROTECTED, v); }
    HRESULT WINAPI TT_NOSP GetShadow(LONG *v) override { return get_eff(CFE_SHADOW, TF_SHADOW, v); }
    HRESULT WINAPI SetShadow(LONG v) override { return set_eff(CFE_SHADOW, TF_SHADOW, v); }
    HRESULT WINAPI TT_NOSP GetSize(float *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        float out = (dmask & TF_SIZE) ? ((float)snap.height / 20.0f) : -9999999.0f;
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetSize(float v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999.0f) return S_OK;
        if (!tom_valid_f(v) || !(v > 0.0f)) return E_INVALIDARG;
        cf.height = (int)(v * 20.0f + 0.5f);
        commit(TF_SIZE);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetSmallCaps(LONG *v) override { return get_eff(CFE_SMALLCAPS, TF_SMALLCAPS, v); }
    HRESULT WINAPI SetSmallCaps(LONG v) override { return set_eff(CFE_SMALLCAPS, TF_SMALLCAPS, v); }
    HRESULT WINAPI TT_NOSP GetSpacing(float *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        float out = (dmask & TF_SPACING) ? ((float)snap.spacing / 20.0f) : -9999999.0f;
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetSpacing(float v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999.0f) return S_OK;
        if (!tom_valid_f(v)) return E_INVALIDARG;
        cf.spacing = (int16_t)std::clamp(v >= 0.0f ? (v * 20.0f + 0.5f) : (v * 20.0f - 0.5f), -32768.0f, 32767.0f);
        commit(TF_SPACING);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStrikeThrough(LONG *v) override { return get_eff(CFE_STRIKEOUT, TF_STRIKE, v); }
    HRESULT WINAPI SetStrikeThrough(LONG v) override { return set_eff(CFE_STRIKEOUT, TF_STRIKE, v); }
    HRESULT WINAPI TT_NOSP GetSubscript(LONG *v) override { return get_eff(CFE_SUBSCRIPT, TF_SUBSCRIPT, v); }
    HRESULT WINAPI SetSubscript(LONG v) override { return set_eff(CFE_SUBSCRIPT, TF_SUBSCRIPT, v); }
    HRESULT WINAPI TT_NOSP GetSuperscript(LONG *v) override { return get_eff(CFE_SUPERSCRIPT, TF_SUPERSCRIPT, v); }
    HRESULT WINAPI SetSuperscript(LONG v) override { return set_eff(CFE_SUPERSCRIPT, TF_SUPERSCRIPT, v); }
    HRESULT WINAPI TT_NOSP GetUnderline(LONG *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        LONG out = !(dmask & TF_UNDERLINE) ? -9999999 : ((snap.effects & CFE_UNDERLINE) ? 1 : 0);
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetUnderline(LONG v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999) return S_OK;
        if (v) cf.effects |= CFE_UNDERLINE; else cf.effects &= ~CFE_UNDERLINE;
        commit(TF_UNDERLINE);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetWeight(LONG *v) override
    {
        if (!v) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        CF snap; uint32_t dmask = ~0u;
        snapshot_live(snap, dmask);
        LONG out = !(dmask & TF_WEIGHT) ? -9999999 : (snap.weight ? snap.weight : ((snap.effects & CFE_BOLD) ? 700 : 400));
        return re_poke(v, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetWeight(LONG v) override
    {
        if (!live()) return E_CO_RELEASED;
        if (v == -9999999) return S_OK;
        if (v < 0 || v > 1000) return E_INVALIDARG;
        cf.weight = (uint16_t)v;
        if (v >= 700) cf.effects |= CFE_BOLD; else cf.effects &= ~CFE_BOLD;
        commit(TF_WEIGHT);
        return S_OK;
    }
};

static void tom_apply_pf_mask(PF &dst, const PF &src, DWORD mask)
{
    if (mask & PFM_ALIGNMENT) dst.align = src.align;
    if (mask & PFM_STARTINDENT) dst.start = src.start;
    if (mask & PFM_OFFSET) dst.offset = src.offset;
    if (mask & PFM_RIGHTINDENT) dst.right = src.right;
    if (mask & PFM_SPACEBEFORE) dst.before = src.before;
    if (mask & PFM_SPACEAFTER) dst.after = src.after;
    if (mask & PFM_LINESPACING) { dst.rule = src.rule; dst.spacing = src.spacing; }
    if (mask & PFM_NUMBERING) dst.numbering = src.numbering;
    if (mask & PFM_NUMBERINGSTART) dst.numstart = src.numstart;
    if (mask & PFM_TABSTOPS) {
        dst.ntabs = src.ntabs;
        for (int i = 0; i < src.ntabs && i < 32; i++) dst.tabs[i] = src.tabs[i];
    }
}

static void tom_write_range_pf(re *ed, LONG rlo, LONG rhi, const PF &src, DWORD mask)
{
    if (!ed || !mask) return;
    doc &d = ed->d;
    int n = d.size();
    int lo = std::clamp((int)rlo, 0, n), hi = std::clamp((int)rhi, lo, n);
    bool final_mark = rhi > n;
    std::vector<int> paras;
    int ps = 0, pe = 0;
    d.para_of(lo, &ps, &pe);
    paras.push_back(pe);
    while (pe < n && (pe + 1 < hi || (final_mark && pe + 1 <= n))) {
        d.para_of(pe + 1, &ps, &pe);
        paras.push_back(pe);
    }
    DeadOleGuard dead;
    int plo = std::min(paras.front(), n);
    int phi = std::min(paras.back() + 1, n);
    push_undo_range(ed, plo, phi, phi - plo, false, &dead.vec());
    for (int pmark : paras) {
        PF f = d.para_pf(pmark);
        tom_apply_pf_mask(f, src, mask);
        uint16_t idx = d.pf_index(f);
        if (pmark < n) d.pf[(size_t)pmark] = idx; else d.end_pf = idx;
        if (!n) ed->def_pf = f;
    }
    ed->dirty = true;
    ed->layout_gen++;
    ed->modified = true;
    dead.flush();
}

static uint16_t tom_align_to_pfa(LONG v)
{
    switch (v) {
    case 1: return PFA_CENTER;
    case 2: return PFA_RIGHT;
    case 3: return PFA_JUSTIFY;
    default: return PFA_LEFT;
    }
}
static LONG pfa_to_tom_align(uint16_t a)
{
    switch (a) {
    case PFA_CENTER: return 1;
    case PFA_RIGHT: return 2;
    case PFA_JUSTIFY: return 3;
    default: return 0;
    }
}

static HRESULT tom_read_para_iface(tt_tom::ITextPara_ *p, PF &src, DWORD &mask)
{
    if (!p) return E_INVALIDARG;
    if (!tt_probe_com_iface(p, 55, true)) return E_INVALIDARG;
    { tt::AppCall app; p->AddRef(); }
    tt::UnwindUndo p_undo(p, [](void *x) { tt::AppCall app; static_cast<tt_tom::ITextPara_ *>(x)->Release(); });
    src = PF();
    mask = 0;
    LONG lv = 0;
    float fv = 0.0f;
    HRESULT hr = E_FAIL;
    { tt::AppCall app; hr = p->GetAlignment(&lv); }
    if (hr == S_OK && lv >= 0 && lv <= 3) { src.align = tom_align_to_pfa(lv); mask |= PFM_ALIGNMENT; }
    { tt::AppCall app; hr = p->GetFirstLineIndent(&fv); }
    if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv)) { src.offset = (int)(fv * 20.0f); mask |= PFM_OFFSET; }
    { tt::AppCall app; hr = p->GetLeftIndent(&fv); }
    if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv)) { src.start = (int)(fv * 20.0f); mask |= PFM_STARTINDENT; }
    { tt::AppCall app; hr = p->GetRightIndent(&fv); }
    if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv)) { src.right = (int)(fv * 20.0f); mask |= PFM_RIGHTINDENT; }
    { tt::AppCall app; hr = p->GetSpaceBefore(&fv); }
    if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv)) { src.before = (int)(fv * 20.0f); mask |= PFM_SPACEBEFORE; }
    { tt::AppCall app; hr = p->GetSpaceAfter(&fv); }
    if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv)) { src.after = (int)(fv * 20.0f); mask |= PFM_SPACEAFTER; }
    { tt::AppCall app; hr = p->GetLineSpacingRule(&lv); }
    HRESULT hr2 = E_FAIL;
    { tt::AppCall app; hr2 = p->GetLineSpacing(&fv); }
    if (hr == S_OK && hr2 == S_OK && lv != -9999999 && fv != -9999999.0f && tom_valid_f(fv)) {
        src.rule = (uint8_t)lv;
        src.spacing = (int)(fv * 20.0f);
        mask |= PFM_LINESPACING;
    }
    { tt::AppCall app; hr = p->GetListType(&lv); }
    if (hr == S_OK && lv != -9999999) { src.numbering = (uint16_t)lv; mask |= PFM_NUMBERING; }
    { tt::AppCall app; hr = p->GetListStart(&lv); }
    if (hr == S_OK && lv != -9999999) { src.numstart = (uint16_t)lv; mask |= PFM_NUMBERINGSTART; }
    { tt::AppCall app; hr = p->GetTabCount(&lv); }
    if (hr == S_OK && lv >= 0 && lv <= 32) {
        src.ntabs = (int16_t)lv;
        for (LONG i = 0; i < lv; i++) {
            float tp = 0.0f; LONG ta = 0, tl = 0;
            HRESULT thr;
            { tt::AppCall app; thr = p->GetTab(i, &tp, &ta, &tl); }
            src.tabs[i] = (thr == S_OK && tom_valid_f(tp)) ? (int)(tp * 20.0f) : 0;
        }
        mask |= PFM_TABSTOPS;
    }
    p_undo.end();
    { tt::AppCall app; p->Release(); }
    return S_OK;
}

struct TomPara final : tt::Com<TomPara, tt_tom::ITextPara_>, TomChild {
    TomRange *parent_range = nullptr;
    PF pf;
    bool detached = false;
    LONG style = 0, hyph = 0, keep_tog = 0, keep_next = 0, list_align = 0, list_lvl = 0, no_ln = 0, pbb = 0, widow = 0;
    float list_tab = 0.0f;
    TomPara(re *e, TomRange *pr, const PF &p, bool det = false)
        : TomChild(det ? nullptr : e), parent_range(det ? nullptr : pr), pf(p), detached(det)
    {
        if (parent_range) tom_range_addref(parent_range);
    }
    ~TomPara()
    {
        if (parent_range) { TomRange *pr = parent_range; parent_range = nullptr; tom_range_release(pr); }
    }
    bool live() const { return detached || ed != nullptr; }
    PF current_pf() const
    {
        if (detached || !ed || !parent_range) return pf;
        LONG lo = 0, hi = 0; bool is_sel = false;
        tom_range_bounds(parent_range, lo, hi, is_sel);
        return ed->d.pfs[pf_at(ed, (int)lo)];
    }
    WINAPI void commit(DWORD mask)
    {
        if (detached || !ed) return;
        LONG lo = 0, hi = 0; bool is_sel = false;
        if (parent_range) tom_range_bounds(parent_range, lo, hi, is_sel);
        else { lo = sel_lo(ed); hi = sel_hi(ed); }
        tom_write_range_pf(ed, lo, hi, pf, mask);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_tom::IID_ITextPara, &tt_tom::IID_IDispatch }); }
    HRESULT WINAPI TT_NOSP GetTypeInfoCount(UINT *pct) override { UINT v = 1; if (!pct || !tt_mem_writable(pct, sizeof(*pct)) || !tt_probe_poke_copy(pct, &v, sizeof(v))) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, DWORD, tt_tom::ITypeInfo_ **pp) override { return tom_get_typeinfo(tt_tom::IID_ITextPara, i, pp); }
    HRESULT WINAPI TT_NOSP GetIDsOfNames(const GUID &riid, WCHAR **names, UINT cnt, DWORD, LONG *ids) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        static const TomDispEntry k_tp[] = {
            { "Alignment", 1 }, { "LeftIndent", 2 }, { "RightIndent", 3 },
            { "FirstLineIndent", 4 }, { "SpaceBefore", 5 }, { "SpaceAfter", 6 }, { "LineSpacing", 7 }
        };
        return tom_disp_lookup(k_tp, sizeof(k_tp) / sizeof(k_tp[0]), names, cnt, ids);
    }
    HRESULT WINAPI Invoke(LONG id, const GUID &riid, DWORD, WORD flags, void *dp, void *res, void *, UINT *) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        bool is_put = (flags & (4 | 8)) != 0;
        LONG lv = 0; float fv = 0.0f; HRESULT hr = S_OK;
        switch (id) {
        case 1: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetAlignment(lv) : (HRESULT)0x80020005u) : ((hr = GetAlignment(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 2:
            if (is_put) {
                if (!tom_arg_float(dp, 0, &fv)) return (HRESULT)0x80020005u;
                float first = 0.0f, right = 0.0f;
                if (HRESULT ghr = GetFirstLineIndent(&first); ghr < 0) return ghr;
                if (HRESULT ghr = GetRightIndent(&right); ghr < 0) return ghr;
                return SetIndents(first, fv, right);
            }
            return (hr = GetLeftIndent(&fv)) < 0 ? hr : tom_ret_float(res, fv);
        case 3: return is_put ? (tom_arg_float(dp, 0, &fv) ? SetRightIndent(fv) : (HRESULT)0x80020005u) : ((hr = GetRightIndent(&fv)) < 0 ? hr : tom_ret_float(res, fv));
        case 4:
            if (is_put) {
                if (!tom_arg_float(dp, 0, &fv)) return (HRESULT)0x80020005u;
                float left = 0.0f, right = 0.0f;
                if (HRESULT ghr = GetLeftIndent(&left); ghr < 0) return ghr;
                if (HRESULT ghr = GetRightIndent(&right); ghr < 0) return ghr;
                return SetIndents(fv, left, right);
            }
            return (hr = GetFirstLineIndent(&fv)) < 0 ? hr : tom_ret_float(res, fv);
        case 5: return is_put ? (tom_arg_float(dp, 0, &fv) ? SetSpaceBefore(fv) : (HRESULT)0x80020005u) : ((hr = GetSpaceBefore(&fv)) < 0 ? hr : tom_ret_float(res, fv));
        case 6: return is_put ? (tom_arg_float(dp, 0, &fv) ? SetSpaceAfter(fv) : (HRESULT)0x80020005u) : ((hr = GetSpaceAfter(&fv)) < 0 ? hr : tom_ret_float(res, fv));
        case 7: return (hr = GetLineSpacing(&fv)) < 0 ? hr : tom_ret_float(res, fv);
        default: return (HRESULT)0x80020003u;
        }
    }
    HRESULT WINAPI GetDuplicate(tt_tom::ITextPara_ **p) override
    {
        tt_tom::ITextPara_ *z = nullptr;
        if (!re_poke(p, z)) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        auto *dup = new (std::nothrow) TomPara(nullptr, nullptr, current_pf(), true);
        if (!dup) return E_OUTOFMEMORY;
        dup->style = style; dup->hyph = hyph; dup->keep_tog = keep_tog; dup->keep_next = keep_next;
        dup->list_align = list_align; dup->list_lvl = list_lvl; dup->no_ln = no_ln;
        dup->pbb = pbb; dup->widow = widow; dup->list_tab = list_tab;
        tt_tom::ITextPara_ *iface = dup;
        if (!re_poke(p, iface)) { dup->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI SetDuplicate(tt_tom::ITextPara_ *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!live()) return E_CO_RELEASED;
        tt::SelfPin<TomPara> self_pin(this);
        tt::CtlRef<re> pin = ed ? tom_pin(ed) : tt::CtlRef<re>();
        PF src; DWORD mask = 0;
        if (HRESULT hr = tom_read_para_iface(p, src, mask); hr < 0) return hr;
        if (!live()) return E_CO_RELEASED;
        if (mask) {
            pf = current_pf();
            tom_apply_pf_mask(pf, src, mask);
            commit(mask);
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP CanChange(LONG *pb) override { if (!live()) return E_CO_RELEASED; LONG v = -1; if (pb && !re_poke(pb, v)) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI TT_NOSP IsEqual(tt_tom::ITextPara_ *p, LONG *pb) override { if (!live()) return E_CO_RELEASED; if (!p) { LONG z = 0; if (pb) (void)re_poke(pb, z); return E_INVALIDARG; } LONG v = (p == static_cast<tt_tom::ITextPara_ *>(this)) ? -1 : 0; if (pb && !re_poke(pb, v)) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI TT_NOSP Reset(LONG) override { if (!live()) return E_CO_RELEASED; pf = ed ? ed->def_pf : PF(); commit(PFM_ALL2); return S_OK; }
    HRESULT WINAPI GetStyle(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, style) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetStyle(LONG v) override { if (!live()) return E_CO_RELEASED; style = v; return S_OK; }
    HRESULT WINAPI TT_NOSP GetAlignment(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; LONG out = pfa_to_tom_align(current_pf().align); return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP SetAlignment(LONG v) override { if (!live()) return E_CO_RELEASED; if (v < 0 || v > 3) return E_INVALIDARG; pf = current_pf(); pf.align = tom_align_to_pfa(v); commit(PFM_ALIGNMENT); return S_OK; }
    HRESULT WINAPI GetHyphenation(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, hyph) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetHyphenation(LONG v) override { if (!live()) return E_CO_RELEASED; hyph = v; return S_OK; }
    HRESULT WINAPI TT_NOSP GetFirstLineIndent(float *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; float out = (float)current_pf().offset / 20.0f; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetKeepTogether(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, keep_tog) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetKeepTogether(LONG v) override { if (!live()) return E_CO_RELEASED; keep_tog = v; return S_OK; }
    HRESULT WINAPI GetKeepWithNext(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, keep_next) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetKeepWithNext(LONG v) override { if (!live()) return E_CO_RELEASED; keep_next = v; return S_OK; }
    HRESULT WINAPI TT_NOSP GetLeftIndent(float *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; float out = (float)current_pf().start / 20.0f; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetLineSpacing(float *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; float out = (float)current_pf().spacing / 20.0f; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetLineSpacingRule(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; LONG out = current_pf().rule; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetListAlignment(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, list_align) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetListAlignment(LONG v) override { if (!live()) return E_CO_RELEASED; list_align = v; return S_OK; }
    HRESULT WINAPI GetListLevelIndex(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, list_lvl) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetListLevelIndex(LONG v) override { if (!live()) return E_CO_RELEASED; list_lvl = v; return S_OK; }
    HRESULT WINAPI TT_NOSP GetListStart(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; LONG out = current_pf().numstart; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP SetListStart(LONG v) override { if (!live()) return E_CO_RELEASED; pf = current_pf(); pf.numstart = (uint16_t)v; commit(PFM_NUMBERINGSTART); return S_OK; }
    HRESULT WINAPI GetListTab(float *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, list_tab) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetListTab(float v) override { if (!live()) return E_CO_RELEASED; list_tab = v; return S_OK; }
    HRESULT WINAPI TT_NOSP GetListType(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; LONG out = current_pf().numbering; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP SetListType(LONG v) override { if (!live()) return E_CO_RELEASED; pf = current_pf(); pf.numbering = (uint16_t)v; commit(PFM_NUMBERING); return S_OK; }
    HRESULT WINAPI GetNoLineNumber(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, no_ln) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetNoLineNumber(LONG v) override { if (!live()) return E_CO_RELEASED; no_ln = v; return S_OK; }
    HRESULT WINAPI GetPageBreakBefore(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, pbb) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetPageBreakBefore(LONG v) override { if (!live()) return E_CO_RELEASED; pbb = v; return S_OK; }
    HRESULT WINAPI TT_NOSP GetRightIndent(float *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; float out = (float)current_pf().right / 20.0f; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP SetRightIndent(float v) override { if (!live()) return E_CO_RELEASED; if (!tom_valid_f(v)) return E_INVALIDARG; pf = current_pf(); pf.right = (int)(v * 20.0f); commit(PFM_RIGHTINDENT); return S_OK; }
    HRESULT WINAPI TT_NOSP SetIndents(float start, float left, float right) override { if (!live()) return E_CO_RELEASED; if (!tom_valid_f(start) || !tom_valid_f(left) || !tom_valid_f(right)) return E_INVALIDARG; pf = current_pf(); pf.offset = (int)(start * 20.0f); pf.start = (int)(left * 20.0f); pf.right = (int)(right * 20.0f); commit(PFM_STARTINDENT | PFM_OFFSET | PFM_RIGHTINDENT); return S_OK; }
    HRESULT WINAPI TT_NOSP SetLineSpacing(LONG rule, float sp) override { if (!live()) return E_CO_RELEASED; if (!tom_valid_f(sp)) return E_INVALIDARG; pf = current_pf(); pf.rule = (uint8_t)rule; pf.spacing = (int)(sp * 20.0f); commit(PFM_LINESPACING); return S_OK; }
    HRESULT WINAPI TT_NOSP GetSpaceAfter(float *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; float out = (float)current_pf().after / 20.0f; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP SetSpaceAfter(float v) override { if (!live()) return E_CO_RELEASED; if (!tom_valid_f(v)) return E_INVALIDARG; pf = current_pf(); pf.after = (int)(v * 20.0f); commit(PFM_SPACEAFTER); return S_OK; }
    HRESULT WINAPI TT_NOSP GetSpaceBefore(float *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; float out = (float)current_pf().before / 20.0f; return re_poke(v, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP SetSpaceBefore(float v) override { if (!live()) return E_CO_RELEASED; if (!tom_valid_f(v)) return E_INVALIDARG; pf = current_pf(); pf.before = (int)(v * 20.0f); commit(PFM_SPACEBEFORE); return S_OK; }
    HRESULT WINAPI GetWidowControl(LONG *v) override { if (!v) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; return re_poke(v, widow) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetWidowControl(LONG v) override { if (!live()) return E_CO_RELEASED; widow = v; return S_OK; }
    HRESULT WINAPI TT_NOSP GetTabCount(LONG *cnt) override { if (!cnt) return E_INVALIDARG; if (!live()) return E_CO_RELEASED; LONG out = current_pf().ntabs; return re_poke(cnt, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP AddTab(float pos, LONG, LONG) override { if (!live()) return E_CO_RELEASED; if (!tom_valid_f(pos)) return E_INVALIDARG; pf = current_pf(); if (pf.ntabs >= 32) return E_FAIL; pf.tabs[pf.ntabs++] = (int)(pos * 20.0f); commit(PFM_TABSTOPS); return S_OK; }
    HRESULT WINAPI TT_NOSP ClearAllTabs() override { if (!live()) return E_CO_RELEASED; pf = current_pf(); pf.ntabs = 0; commit(PFM_TABSTOPS); return S_OK; }
    HRESULT WINAPI DeleteTab(float pos) override
    {
        if (!live()) return E_CO_RELEASED;
        if (!tom_valid_f(pos)) return E_INVALIDARG;
        pf = current_pf();
        int tw = (int)(pos * 20.0f);
        for (int i = 0; i < pf.ntabs; i++) {
            if (pf.tabs[i] == tw) {
                for (int j = i + 1; j < pf.ntabs; j++) pf.tabs[j - 1] = pf.tabs[j];
                pf.ntabs--;
                commit(PFM_TABSTOPS);
                return S_OK;
            }
        }
        return S_FALSE;
    }
    HRESULT WINAPI TT_NOSP GetTab(LONG i, float *pos, LONG *align, LONG *leader) override
    {
        if (!live()) return E_CO_RELEASED;
        PF cur = current_pf();
        if (i < 0 || i >= cur.ntabs) return E_INVALIDARG;
        float pv = (float)cur.tabs[i] / 20.0f;
        LONG z = 0;
        if ((pos && !re_poke(pos, pv)) || (align && !re_poke(align, z)) || (leader && !re_poke(leader, z)))
            return E_INVALIDARG;
        return S_OK;
    }
};

struct TomRange final : tt::Com<TomRange, tt_tom::ITextSelection_>, TomChild {
    bool is_sel;
    LONG start_cp = 0, end_cp = 0;
    LONG sel_flags = 0;
    TomRange(re *e, bool sel, LONG a = 0, LONG b = 0) : TomChild(e, true), is_sel(sel)
    {
        if (e && !sel) set_bounds(a, b);
    }
    int story_len() const { return ed ? len(ed) + 1 : 0; }
    WINAPI void get_bounds(LONG &lo, LONG &hi) const
    {
        if (!ed) { lo = hi = 0; return; }
        if (is_sel) { lo = sel_lo(ed); hi = sel_hi(ed); }
        else {
            LONG lim = story_len();
            lo = std::clamp<LONG>(start_cp, 0, lim);
            hi = std::clamp<LONG>(end_cp, lo, lim);
        }
    }
    WINAPI void set_bounds(LONG a, LONG b)
    {
        if (!ed) return;
        LONG lim = story_len();
        if (a < 0) a = 0;
        if (b < 0) b = 0;
        if (a > lim) a = lim;
        if (b > lim) b = lim;
        if (a == lim && b == lim && lim > 0) a = b = lim - 1;
        if (is_sel) {
            tt::CtlRef<re> pin = tom_pin(ed);
            set_selection(ed, (int)a, (int)b);
        } else {
            start_cp = std::min(a, b);
            end_cp = std::max(a, b);
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (is_sel) return qi(iid, out, { &tt_tom::IID_ITextSelection, &tt_tom::IID_ITextRange, &tt_tom::IID_IDispatch });
        return qi(iid, out, { &tt_tom::IID_ITextRange, &tt_tom::IID_IDispatch });
    }
    HRESULT WINAPI TT_NOSP GetTypeInfoCount(UINT *pct) override { UINT v = 1; if (!pct || !tt_mem_writable(pct, sizeof(*pct)) || !tt_probe_poke_copy(pct, &v, sizeof(v))) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, DWORD, tt_tom::ITypeInfo_ **pp) override
    {
        return tom_get_typeinfo(is_sel ? tt_tom::IID_ITextSelection : tt_tom::IID_ITextRange, i, pp);
    }
    HRESULT WINAPI TT_NOSP GetIDsOfNames(const GUID &riid, WCHAR **names, UINT cnt, DWORD, LONG *ids) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        static const TomDispEntry k_tr[] = {
            { "Text", 0 }, { "Char", 1 }, { "Start", 2 }, { "End", 3 },
            { "StoryLength", 4 }, { "Font", 5 }, { "Para", 6 }, { "Collapse", 7 }, { "Delete", 8 }
        };
        return tom_disp_lookup(k_tr, sizeof(k_tr) / sizeof(k_tr[0]), names, cnt, ids);
    }
    HRESULT WINAPI Invoke(LONG id, const GUID &riid, DWORD, WORD flags, void *dp, void *res, void *, UINT *) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        bool is_put = (flags & (4 | 8)) != 0;
        LONG lv = 0; HRESULT hr = S_OK;
        switch (id) {
        case 0: {
            if (is_put) {
                TomVariant v{};
                if (!tom_arg_var(dp, 0, &v)) return (HRESULT)0x8002000Eu;
                if (v.vt != 8) return (HRESULT)0x80020005u;
                return SetText(v.bstrVal);
            }
            WCHAR *b = nullptr;
            hr = GetText(&b);
            return hr < 0 ? hr : tom_ret_bstr(res, b);
        }
        case 1: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetChar(lv) : (HRESULT)0x80020005u) : ((hr = GetChar(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 2: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetStart(lv) : (HRESULT)0x80020005u) : ((hr = GetStart(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 3: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetEnd(lv) : (HRESULT)0x80020005u) : ((hr = GetEnd(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 4: return (hr = GetStoryLength(&lv)) < 0 ? hr : tom_ret_long(res, lv);
        case 5: { tt_tom::ITextFont_ *f = nullptr; hr = GetFont(&f); return hr < 0 ? hr : tom_ret_disp(res, f); }
        case 6: { tt_tom::ITextPara_ *p = nullptr; hr = GetPara(&p); return hr < 0 ? hr : tom_ret_disp(res, p); }
        case 7: return tom_arg_long(dp, 0, &lv) ? Collapse(lv) : Collapse(1);
        case 8: { LONG unit = 1, count = 1, delta = 0; tom_arg_long(dp, 0, &unit); tom_arg_long(dp, 1, &count); hr = Delete(unit, count, &delta); return hr < 0 ? hr : tom_ret_long(res, delta); }
        default: return (HRESULT)0x80020003u;
        }
    }
    HRESULT WINAPI GetText(WCHAR **bstr) override
    {
        WCHAR *z = nullptr;
        bool ok_b = re_poke(bstr, z);
        if (!ed) return E_CO_RELEASED;
        if (!ok_b) return E_INVALIDARG;
        LONG lo, hi; get_bounds(lo, hi);
        if (lo == hi) return S_OK;
        int n = len(ed);
        std::u16string s;
        if (lo < n) s.append(ed->d.text, (size_t)lo, (size_t)(std::min<LONG>(hi, n) - lo));
        if (hi > n && (ed->text_mode & TM_RICHTEXT)) s.push_back(u'\r');
        WCHAR *bs = tt_alloc_bstr(s);
        if (!bs) return E_OUTOFMEMORY;
        if (!re_poke(bstr, bs)) { tt_SysFreeString(bs); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI SetText(WCHAR *bstr) override
    {
        if (!ed) return E_CO_RELEASED;
        tt::CtlRef<re> pin = tom_pin(ed);
        if (readonly(ed)) return E_ACCESS_DENIED_;
        std::u16string raw;
        if (bstr) {
            size_t blen = 0;
            if (!tt_peek_len(bstr, &blen) || !re_peek_u16_s(bstr, blen, raw)) return E_INVALIDARG;
        }
        LONG lo, hi; get_bounds(lo, hi);
        int n = len(ed);
        int rlo = std::min<int>((int)lo, n), rhi = std::min<int>((int)hi, n);
        std::u16string s = normalize(raw, !is_multiline(ed));
        DeadOleGuard dead;
        push_undo_range(ed, rlo, rhi, (int)s.size(), false, &dead.vec());
        CF cf = rlo < n ? ed->d.cfs[ed->d.cf[(size_t)rlo]] : ed->ins_cf;
        replace_range(ed, rlo, rhi, plain_doc(s, cf, pf_at(ed, rlo), ed->d), &dead.vec());
        ed->modified = true;
        set_bounds(rlo, rlo + (LONG)s.size());
        if (ed) doc_changed(ed);
        dead.flush();
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetChar(LONG *ch) override
    {
        if (!ed) return E_CO_RELEASED;
        if (!ch) return E_INVALIDARG;
        LONG lo, hi; get_bounds(lo, hi);
        LONG out = (lo < len(ed)) ? (LONG)ed->d.text[(size_t)lo] : (LONG)'\r';
        return re_poke(ch, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetChar(LONG ch) override
    {
        if (!ed) return E_CO_RELEASED;
        tt::CtlRef<re> pin = tom_pin(ed);
        if (readonly(ed)) return E_ACCESS_DENIED_;
        LONG lo, hi; get_bounds(lo, hi);
        int n = len(ed);
        int pos = std::min<int>((int)lo, n);
        DeadOleGuard dead;
        push_undo_range(ed, pos, std::min(pos + 1, n), 1, false, &dead.vec());
        char16_t c = (char16_t)(ch & 0xFFFF);
        CF cf = pos < n ? ed->d.cfs[ed->d.cf[(size_t)pos]] : ed->ins_cf;
        replace_range(ed, pos, std::min(pos + 1, n), plain_doc(std::u16string(1, c), cf, pf_at(ed, pos), ed->d), &dead.vec());
        ed->modified = true;
        doc_changed(ed);
        dead.flush();
        return S_OK;
    }
    HRESULT WINAPI GetDuplicate(tt_tom::ITextRange_ **r) override
    {
        if (!ed) return E_CO_RELEASED;
        tt_tom::ITextRange_ *z = nullptr;
        if (!re_poke(r, z)) return E_INVALIDARG;
        LONG lo, hi; get_bounds(lo, hi);
        auto *dup = new (std::nothrow) TomRange(ed, false, lo, hi);
        if (!dup) return E_OUTOFMEMORY;
        tt_tom::ITextRange_ *iface = dup;
        if (!re_poke(r, iface)) { dup->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetFormattedText(tt_tom::ITextRange_ **r) override { return GetDuplicate(r); }
    HRESULT WINAPI SetFormattedText(tt_tom::ITextRange_ *r) override
    {
        if (!r || !tt_probe_com_slots(r, { 7 })) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        tt::SelfPin<TomRange> self_pin(this);
        WCHAR *txt = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = r->GetText(&txt); }
        if (hr < 0) return hr;
        tt::UnwindUndo txt_undo(txt, [](void *p) { if (p) tt_SysFreeString((WCHAR *)p); });
        if (!ed) { txt_undo.end(); if (txt) tt_SysFreeString(txt); return E_CO_RELEASED; }
        hr = SetText(txt);
        txt_undo.end();
        if (txt) tt_SysFreeString(txt);
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetStart(LONG *cp) override { if (!ed) return E_CO_RELEASED; if (!cp) return E_INVALIDARG; LONG lo, hi; get_bounds(lo, hi); return re_poke(cp, lo) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetStart(LONG cp) override
    {
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        LONG want_hi = cp > hi ? cp : hi;
        set_bounds(cp, want_hi);
        LONG nlo, nhi; get_bounds(nlo, nhi);
        return (nlo == lo && nhi == hi) ? S_FALSE : S_OK;
    }
    HRESULT WINAPI TT_NOSP GetEnd(LONG *cp) override { if (!ed) return E_CO_RELEASED; if (!cp) return E_INVALIDARG; LONG lo, hi; get_bounds(lo, hi); return re_poke(cp, hi) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetEnd(LONG cp) override
    {
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        LONG want_lo = cp < lo ? cp : lo;
        set_bounds(want_lo, cp);
        LONG nlo, nhi; get_bounds(nlo, nhi);
        return (nlo == lo && nhi == hi) ? S_FALSE : S_OK;
    }
    HRESULT WINAPI GetFont(tt_tom::ITextFont_ **f) override
    {
        if (!ed) return E_CO_RELEASED;
        tt_tom::ITextFont_ *z = nullptr;
        if (!re_poke(f, z)) return E_INVALIDARG;
        LONG lo, hi; get_bounds(lo, hi);
        CF cf = (lo < len(ed)) ? ed->d.cfs[ed->d.cf[(size_t)lo]] : ed->ins_cf;
        auto *tf = new (std::nothrow) TomFont(ed, this, cf, false);
        if (!tf) return E_OUTOFMEMORY;
        tt_tom::ITextFont_ *iface = tf;
        if (!re_poke(f, iface)) { tf->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI SetFont(tt_tom::ITextFont_ *f) override
    {
        if (!f) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        void *vt0 = nullptr;
        if (!tt_peek_ptr(f, &vt0) || !vt0 || !tt_probe_com_iface(f, 3, true)) return E_INVALIDARG;
        tt::SelfPin<TomRange> self_pin(this);
        tt_tom::ITextFont_ *tf = nullptr;
        HRESULT qhr = re_qi_guest(f, tt_tom::IID_ITextFont, &tf);
        if (qhr < 0 || !tf) return E_INVALIDARG;
        void *vt = nullptr;
        if (!tt_peek_ptr(tf, &vt) || !vt || !tt_probe_com_iface(tf, 3, true)) return E_INVALIDARG;
        tt::UnwindUndo tf_undo(tf, re_ole_unwind_release);
        if (!tt_probe_com_iface(tf, 62, true)) { tf_undo.end(); { tt::AppCall app; tf->Release(); } return E_INVALIDARG; }
        if (!ed) { tf_undo.end(); { tt::AppCall app; tf->Release(); } return E_CO_RELEASED; }
        struct FontStage { LONG lv; float fv; WCHAR *nm; };
        auto *fs = (FontStage *)tt_heap_alloc(sizeof(FontStage), true);
        if (!fs) { tf_undo.end(); { tt::AppCall app; tf->Release(); } return E_OUTOFMEMORY; }
        tt::UnwindUndo fs_undo(fs, tt_heap_free);
        CF src = ed->def_cf;
        uint32_t mask = 0;
        auto read_eff = [&](HRESULT (WINAPI tt_tom::ITextFont_::*fn)(LONG *), uint32_t tf_bit, DWORD eff) {
            HRESULT hr;
            fs->lv = 0;
            { tt::AppCall app; hr = (tf->*fn)(&fs->lv); }
            LONG lv = fs->lv;
            if (hr == S_OK && lv != -9999999) {
                mask |= tf_bit;
                if (lv) src.effects |= eff; else src.effects &= ~eff;
            }
        };
        read_eff(&tt_tom::ITextFont_::GetAllCaps, TF_ALLCAPS, CFE_ALLCAPS);
        read_eff(&tt_tom::ITextFont_::GetBold, TF_BOLD, CFE_BOLD);
        read_eff(&tt_tom::ITextFont_::GetEmboss, TF_EMBOSS, CFE_EMBOSS);
        read_eff(&tt_tom::ITextFont_::GetHidden, TF_HIDDEN, CFE_HIDDEN);
        read_eff(&tt_tom::ITextFont_::GetEngrave, TF_IMPRINT, CFE_IMPRINT);
        read_eff(&tt_tom::ITextFont_::GetItalic, TF_ITALIC, CFE_ITALIC);
        read_eff(&tt_tom::ITextFont_::GetOutline, TF_OUTLINE, CFE_OUTLINE);
        read_eff(&tt_tom::ITextFont_::GetProtected, TF_PROTECTED, CFE_PROTECTED);
        read_eff(&tt_tom::ITextFont_::GetShadow, TF_SHADOW, CFE_SHADOW);
        read_eff(&tt_tom::ITextFont_::GetSmallCaps, TF_SMALLCAPS, CFE_SMALLCAPS);
        read_eff(&tt_tom::ITextFont_::GetStrikeThrough, TF_STRIKE, CFE_STRIKEOUT);
        read_eff(&tt_tom::ITextFont_::GetSubscript, TF_SUBSCRIPT, CFE_SUBSCRIPT);
        read_eff(&tt_tom::ITextFont_::GetSuperscript, TF_SUPERSCRIPT, CFE_SUPERSCRIPT);
        read_eff(&tt_tom::ITextFont_::GetUnderline, TF_UNDERLINE, CFE_UNDERLINE);
        {
            HRESULT hr;
            fs->lv = 0;
            { tt::AppCall app; hr = tf->GetForeColor(&fs->lv); }
            LONG lv = fs->lv;
            if (hr == S_OK && lv != -9999999) {
                mask |= TF_FORECOLOR;
                if (lv == -9999997) src.effects |= CFE_AUTOCOLOR; else { src.effects &= ~CFE_AUTOCOLOR; src.color = (COLORREF)lv; }
            }
            fs->lv = 0;
            { tt::AppCall app; hr = tf->GetBackColor(&fs->lv); }
            lv = fs->lv;
            if (hr == S_OK && lv != -9999999) {
                mask |= TF_BACKCOLOR;
                if (lv == -9999997) src.effects |= CFE_AUTOBACKCOLOR; else { src.effects &= ~CFE_AUTOBACKCOLOR; src.back = (COLORREF)lv; }
            }
            fs->fv = 0.0f;
            { tt::AppCall app; hr = tf->GetSize(&fs->fv); }
            float fv = fs->fv;
            if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv) && fv > 0.0f) { mask |= TF_SIZE; src.height = (int)(fv * 20.0f + 0.5f); }
            fs->fv = 0.0f;
            { tt::AppCall app; hr = tf->GetPosition(&fs->fv); }
            fv = fs->fv;
            if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv)) { mask |= TF_POSITION; src.offset = (int32_t)(fv >= 0.0f ? (fv * 20.0f + 0.5f) : (fv * 20.0f - 0.5f)); }
            fs->fv = 0.0f;
            { tt::AppCall app; hr = tf->GetKerning(&fs->fv); }
            fv = fs->fv;
            if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv) && fv >= 0.0f) { mask |= TF_KERNING; src.kerning = (uint16_t)std::clamp(fv * 20.0f + 0.5f, 0.0f, 65535.0f); }
            fs->fv = 0.0f;
            { tt::AppCall app; hr = tf->GetSpacing(&fs->fv); }
            fv = fs->fv;
            if (hr == S_OK && fv != -9999999.0f && tom_valid_f(fv)) { mask |= TF_SPACING; src.spacing = (int16_t)std::clamp(fv >= 0.0f ? (fv * 20.0f + 0.5f) : (fv * 20.0f - 0.5f), -32768.0f, 32767.0f); }
            fs->lv = 0;
            { tt::AppCall app; hr = tf->GetLanguageID(&fs->lv); }
            lv = fs->lv;
            if (hr == S_OK && lv != -9999999) { mask |= TF_LANG; src.lcid = (uint32_t)lv; }
            fs->lv = 0;
            { tt::AppCall app; hr = tf->GetWeight(&fs->lv); }
            lv = fs->lv;
            if (hr == S_OK && lv != -9999999 && lv >= 0 && lv <= 1000) { mask |= TF_WEIGHT; src.weight = (uint16_t)lv; }
            fs->nm = nullptr;
            { tt::AppCall app; hr = tf->GetName(&fs->nm); }
            WCHAR *nm = fs->nm;
            fs_undo.end();
            tt_heap_free(fs);
            if (hr == S_OK && nm) {
                size_t nmlen = 0;
                std::u16string nm_s;
                if (tt_peek_len(nm, &nmlen) && nmlen && re_peek_u16_s(nm, nmlen, nm_s)) { mask |= TF_NAME; src.face = intern(nm_s); }
                tt_SysFreeString(nm);
            }
            tf_undo.end();
            { tt::AppCall app; tf->Release(); }
        }
        if (!ed) return E_CO_RELEASED;
        if (mask) {
            DeadOleGuard dead;
            LONG lo, hi; get_bounds(lo, hi);
            int rlo = std::clamp((int)lo, 0, len(ed)), rhi = std::clamp((int)hi, rlo, len(ed));
            push_undo_range(ed, rlo, rhi, rhi - rlo, false, &dead.vec());
            tom_write_range_cf(ed, lo, hi, is_sel, src, mask);
            dead.flush();
        }
        return S_OK;
    }
    HRESULT WINAPI GetPara(tt_tom::ITextPara_ **p) override
    {
        if (!ed) return E_CO_RELEASED;
        tt_tom::ITextPara_ *z = nullptr;
        if (!re_poke(p, z)) return E_INVALIDARG;
        LONG lo, hi; get_bounds(lo, hi);
        auto *tp = new (std::nothrow) TomPara(ed, this, ed->d.pfs[pf_at(ed, (int)lo)], false);
        if (!tp) return E_OUTOFMEMORY;
        tt_tom::ITextPara_ *iface = tp;
        if (!re_poke(p, iface)) { tp->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI SetPara(tt_tom::ITextPara_ *p) override
    {
        if (!p) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        tt::SelfPin<TomRange> self_pin(this);
        tt::CtlRef<re> pin = tom_pin(ed);
        PF src; DWORD mask = 0;
        if (HRESULT hr = tom_read_para_iface(p, src, mask); hr < 0) return hr;
        if (!ed) return E_CO_RELEASED;
        if (mask) {
            LONG lo, hi; get_bounds(lo, hi);
            tom_write_range_pf(ed, lo, hi, src, mask);
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStoryLength(LONG *cch) override { if (!ed) return E_CO_RELEASED; if (!cch) return E_INVALIDARG; LONG v = story_len(); return re_poke(cch, v) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI TT_NOSP GetStoryType(LONG *val) override { if (!ed) return E_CO_RELEASED; if (!val) return E_INVALIDARG; LONG v = 0 /* tomUnknownStory */; return re_poke(val, v) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI Collapse(LONG start) override
    {
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        LONG pos = start ? lo : hi;
        set_bounds(pos, pos);
        LONG nlo, nhi; get_bounds(nlo, nhi);
        return (nlo == lo && nhi == hi) ? S_FALSE : S_OK;
    }
    HRESULT WINAPI Expand(LONG unit, LONG *delta) override
    {
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        LONG nlo = lo, nhi = hi, lim = story_len();
        if (unit == 1 /* tomCharacter */) { if (nhi == nlo && nhi < lim) nhi++; }
        else if (unit == 6 /* tomStory */) { nlo = 0; nhi = lim; }
        else if (unit == 4 /* tomParagraph */) { int ps, pe; ed->d.para_of((int)lo, &ps, &pe); nlo = ps; nhi = std::min<LONG>(pe + 1, lim); }
        else if (unit == 2 /* tomWord */) { if (nhi < lim) nhi++; }
        else return E_INVALIDARG;
        LONG d = (nhi - nlo) - (hi - lo);
        set_bounds(nlo, nhi);
        if (delta && !re_poke(delta, d)) return E_INVALIDARG;
        return d ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetIndex(LONG unit, LONG *idx) override
    {
        LONG z = 0;
        if (!re_poke(idx, z)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        int n = len(ed);
        LONG out = 0;
        if (unit == 1 /* tomCharacter */) { out = lo + 1; }
        else if (unit == 6 /* tomStory */) { out = 1; }
        else if (unit == 4 /* tomParagraph */) {
            LONG c = 1;
            for (int i = 0; i < lo && i < n; i++) if (ed->d.text[(size_t)i] == u'\r') c++;
            out = c;
        } else if (unit == 5 /* tomLine */) {
            ensure_layout(ed);
            out = (LONG)line_of(ed, std::min<int>((int)lo, n)) + 1;
        } else if (unit == 2 /* tomWord */) {
            auto is_w = [](char16_t ch) {
                return (ch >= u'0' && ch <= u'9') || (ch >= u'A' && ch <= u'Z') || (ch >= u'a' && ch <= u'z') || ch == u'_' || ch >= 0x80;
            };
            LONG c = 1;
            bool in = n > 0 && is_w(ed->d.text[0]);
            for (int i = 1; i <= lo && i < n; i++) {
                bool now = is_w(ed->d.text[(size_t)i]);
                if (now && !in) c++;
                in = now;
            }
            out = c;
        } else {
            return E_INVALIDARG;
        }
        return re_poke(idx, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI SetIndex(LONG unit, LONG index, LONG extend) override
    {
        if (!ed) return E_CO_RELEASED;
        if (index == 0) return E_INVALIDARG;
        LONG lo, hi; get_bounds(lo, hi);
        int n = len(ed);
        LONG lim = story_len();
        LONG u_start = 0, u_end = 0;
        if (unit == 1 /* tomCharacter */) {
            LONG total = std::max<LONG>(1, lim);
            LONG pos = index > 0 ? (index - 1) : (total + index);
            if (pos < 0 || pos >= total) return S_FALSE;
            u_start = pos; u_end = std::min<LONG>(pos + 1, lim);
        } else if (unit == 6 /* tomStory */) {
            if (index != 1 && index != -1) return S_FALSE;
            u_start = 0; u_end = lim;
        } else if (unit == 4 /* tomParagraph */) {
            std::vector<std::pair<LONG, LONG>> paras;
            int p = 0;
            while (p <= n) {
                int ps = 0, pe = 0;
                ed->d.para_of(p, &ps, &pe);
                LONG end = std::min<LONG>((LONG)pe + 1, lim);
                paras.push_back({ (LONG)ps, end });
                if (pe >= n) break;
                p = pe + 1;
            }
            LONG total = (LONG)paras.size();
            LONG pi = index > 0 ? (index - 1) : (total + index);
            if (pi < 0 || pi >= total) return S_FALSE;
            u_start = paras[(size_t)pi].first;
            u_end = paras[(size_t)pi].second;
        } else if (unit == 5 /* tomLine */) {
            ensure_layout(ed);
            LONG total = (LONG)ed->lines.size();
            if (total <= 0) return S_FALSE;
            LONG li = index > 0 ? (index - 1) : (total + index);
            if (li < 0 || li >= total) return S_FALSE;
            u_start = ed->lines[(size_t)li].start;
            u_end = std::min<LONG>(ed->lines[(size_t)li].end, lim);
        } else if (unit == 2 /* tomWord */) {
            auto is_w = [](char16_t ch) {
                return (ch >= u'0' && ch <= u'9') || (ch >= u'A' && ch <= u'Z') || (ch >= u'a' && ch <= u'z') || ch == u'_' || ch >= 0x80;
            };
            std::vector<std::pair<LONG, LONG>> words;
            for (int i = 0; i < n; ) {
                while (i < n && !is_w(ed->d.text[(size_t)i])) i++;
                if (i >= n) break;
                int ws = i;
                while (i < n && is_w(ed->d.text[(size_t)i])) i++;
                words.push_back({ (LONG)ws, (LONG)i });
            }
            LONG total = (LONG)words.size();
            if (total <= 0) return S_FALSE;
            LONG wi = index > 0 ? (index - 1) : (total + index);
            if (wi < 0 || wi >= total) return S_FALSE;
            u_start = words[(size_t)wi].first;
            u_end = words[(size_t)wi].second;
        } else {
            return E_INVALIDARG;
        }
        if (extend == 1 /* tomExtend */) set_bounds(std::min(lo, u_start), std::max(hi, u_end));
        else set_bounds(u_start, u_end);
        return S_OK;
    }
    HRESULT WINAPI SetRange(LONG active, LONG other) override
    {
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        set_bounds(active, other);
        LONG nlo, nhi; get_bounds(nlo, nhi);
        return (nlo == lo && nhi == hi) ? S_FALSE : S_OK;
    }
    HRESULT WINAPI InRange(tt_tom::ITextRange_ *r, LONG *pb) override
    {
        if (pb) { LONG z = 0; if (!re_poke(pb, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        if (!r || !tt_probe_com_slots(r, { 14, 16 })) return S_FALSE;
        tt::SelfPin<TomRange> self_pin(this);
        if (is_sel) {
            void *sp = nullptr;
            HRESULT qhr = re_qi_guest(r, tt_tom::IID_ITextSelection, &sp);
            if (qhr < 0 || !sp) return S_FALSE;
            if (tt_probe_com_iface(sp, 3, true)) { tt::AppCall app; ((tt::IUnknown *)sp)->Release(); }
            if (!ed) return E_CO_RELEASED;
        }
        auto *ab = (LONG *)tt_heap_alloc(sizeof(LONG) * 2, true);
        if (!ab) return E_OUTOFMEMORY;
        tt::UnwindUndo ab_undo(ab, tt_heap_free);
        HRESULT hr1, hr2 = S_OK;
        { tt::AppCall app; hr1 = r->GetStart(&ab[0]); }
        if (hr1 < 0) { ab_undo.end(); tt_heap_free(ab); return S_FALSE; }
        { tt::AppCall app; hr2 = r->GetEnd(&ab[1]); }
        LONG a = ab[0], b = ab[1];
        ab_undo.end();
        tt_heap_free(ab);
        if (hr2 < 0) return S_FALSE;
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi;
        get_bounds(lo, hi);
        bool in = (lo >= a && hi <= b && (lo < b || (lo == hi && lo == b)));
        if (pb) {
            LONG val = in ? -1 : 0;
            if (!re_poke(pb, val)) return E_POINTER;
        }
        return in ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP InStory(tt_tom::ITextRange_ *r, LONG *pb) override
    {
        if (pb) { LONG z = 0; if (!re_poke(pb, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        if (!r) return S_FALSE;
        if (pb) { LONG t = -1; if (!re_poke(pb, t)) return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI IsEqual(tt_tom::ITextRange_ *r, LONG *pb) override
    {
        if (pb) { LONG z = 0; if (!re_poke(pb, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        if (!r || !tt_probe_com_slots(r, { 14, 16 })) return S_FALSE;
        tt::SelfPin<TomRange> self_pin(this);
        if (is_sel) {
            void *sp = nullptr;
            HRESULT qhr = re_qi_guest(r, tt_tom::IID_ITextSelection, &sp);
            if (qhr < 0 || !sp) return S_FALSE;
            if (tt_probe_com_iface(sp, 3, true)) { tt::AppCall app; ((tt::IUnknown *)sp)->Release(); }
            if (!ed) return E_CO_RELEASED;
        }
        auto *ab = (LONG *)tt_heap_alloc(sizeof(LONG) * 2, true);
        if (!ab) return E_OUTOFMEMORY;
        tt::UnwindUndo ab_undo(ab, tt_heap_free);
        HRESULT hr1, hr2 = S_OK;
        { tt::AppCall app; hr1 = r->GetStart(&ab[0]); }
        if (hr1 < 0) { ab_undo.end(); tt_heap_free(ab); return S_FALSE; }
        { tt::AppCall app; hr2 = r->GetEnd(&ab[1]); }
        LONG a = ab[0], b = ab[1];
        ab_undo.end();
        tt_heap_free(ab);
        if (hr2 < 0) return S_FALSE;
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi;
        get_bounds(lo, hi);
        bool eq = (lo == a && hi == b);
        if (pb) {
            LONG val = eq ? -1 : 0;
            if (!re_poke(pb, val)) return E_POINTER;
        }
        return eq ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Select() override
    {
        if (!ed) return E_CO_RELEASED;
        tt::CtlRef<re> pin = tom_pin(ed);
        LONG lo, hi; get_bounds(lo, hi);
        set_selection(ed, (int)lo, (int)hi);
        if (ed) {
            ensure_layout(ed);
            scroll_to(ed, (int)hi);
            if (ed->yscroll == 0 && is_multiline(ed) && !ed->lines.empty()) {
                RECT fr = format_rect(ed);
                int page = fr.bottom - fr.top;
                int p = std::min<int>((int)hi, len(ed));
                const line &L = ed->lines[(size_t)line_of(ed, p)];
                if (L.y + L.h >= page && ed->doc_h > page)
                    set_yscroll(ed, std::min(ed->doc_h - page, L.y + L.h - page + 1), false);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP StartOf(LONG unit, LONG extend, LONG *delta) override
    {
        if (delta) { LONG z = 0; if (!re_poke(delta, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        if (unit == 1 /* tomCharacter */) {
            if (extend == 1 /* tomExtend */) return S_FALSE;
            if (lo != hi) { set_bounds(lo, lo); if (delta) { LONG v = -1; (void)re_poke(delta, v); } return S_OK; }
            return S_FALSE;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP EndOf(LONG unit, LONG extend, LONG *delta) override
    {
        if (delta) { LONG z = 0; if (!re_poke(delta, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        if (unit == 1 /* tomCharacter */) {
            LONG end = (hi == 0 && story_len() > 0) ? 1 : hi;
            if (extend == 1 /* tomExtend */) {
                set_bounds(lo, end);
                LONG nlo, nhi; get_bounds(nlo, nhi);
                if (nhi != hi) { if (delta) { LONG v = 1; (void)re_poke(delta, v); } return S_OK; }
                return S_FALSE;
            }
            set_bounds(end, end);
            LONG nlo, nhi; get_bounds(nlo, nhi);
            if (nlo != lo) { if (delta) { LONG v = 1; (void)re_poke(delta, v); } return S_OK; }
            return S_FALSE;
        }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP Move(LONG unit, LONG count, LONG *delta) override
    {
        if (delta) { LONG z = 0; if (!re_poke(delta, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        (void)unit;
        if (count == 0) return S_FALSE;
        LONG lo, hi; get_bounds(lo, hi);
        LONG lim = story_len() > 0 ? story_len() - 1 : 0;
        LONG base = count > 0 ? hi : lo;
        LONG rem = count, step = 0;
        if (lo != hi) {
            if (count > 0) { rem--; step = 1; }
            else { rem++; step = -1; }
        }
        LONG npos = (LONG)std::clamp<int64_t>((int64_t)base + (int64_t)rem, 0, (int64_t)lim);
        LONG d = (npos - base) + step;
        set_bounds(npos, npos);
        if (delta) (void)re_poke(delta, d);
        return d ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP MoveStart(LONG unit, LONG count, LONG *delta) override
    {
        if (delta) { LONG z = 0; if (!re_poke(delta, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        LONG lim = story_len() > 0 ? story_len() - 1 : 0;
        LONG nlo = (LONG)std::clamp<int64_t>((int64_t)lo + (int64_t)count, 0, (int64_t)lim);
        LONG d = nlo - lo;
        (void)unit;
        set_bounds(nlo, std::max(nlo, hi));
        if (delta) (void)re_poke(delta, d);
        return d ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP MoveEnd(LONG unit, LONG count, LONG *delta) override
    {
        if (delta) { LONG z = 0; if (!re_poke(delta, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        if (count == 0) return S_FALSE;
        LONG lo, hi; get_bounds(lo, hi);
        LONG lim = story_len();
        if (unit == 6 /* tomStory */) {
            if (count > 0) {
                if (hi >= lim) return S_FALSE;
                set_bounds(lo, lim);
                if (delta) { LONG v = 1; (void)re_poke(delta, v); }
                return S_OK;
            }
            if (hi == 0) return S_FALSE;
            set_bounds(0, 0);
            if (delta) { LONG v = -1; (void)re_poke(delta, v); }
            return S_OK;
        }
        LONG nhi = (LONG)std::clamp<int64_t>((int64_t)hi + (int64_t)count, 0, (int64_t)lim);
        LONG d = nhi - hi;
        set_bounds(std::min(lo, nhi), nhi);
        if (delta) (void)re_poke(delta, d);
        return d ? S_OK : S_FALSE;
    }
    static bool cset_match_char(char16_t ch, bool is_str, const std::u16string &chars, LONG ctype)
    {
        if (is_str) return chars.find(ch) != std::u16string::npos;
        /* Positive ctype: Win32 C1_* bitmask; negative: TOM C1_* built-in charsets (-1..-14) */
        if (ctype < 0) {
            switch (ctype) {
            case -1: /* C1_DEFINED */  return ch != 0;
            case -2: /* C1_UPPER */    ctype = 0x0001; break;
            case -3: /* C1_LOWER */    ctype = 0x0002; break;
            case -4: /* C1_DIGIT */    ctype = 0x0004; break;
            case -5: /* C1_SPACE */    ctype = 0x0008; break;
            case -6: /* C1_PUNCT */    ctype = 0x0010; break;
            case -7: /* C1_CNTRL */    ctype = 0x0020; break;
            case -8: /* C1_BLANK */    ctype = 0x0040; break;
            case -9: /* C1_XDIGIT */   ctype = 0x0080; break;
            case -10: /* C1_ALPHA */   ctype = 0x0100; break;
            case -11: /* C1_ALNUM */   ctype = 0x0104; break;
            case -12: /* C1_PRINT */   return ch >= 0x20 && ch != 0x7F;
            case -13: /* C1_GRAPH */   return ch > 0x20 && ch != 0x7F;
            case -14: /* C1_ASCII */   return ch < 0x80;
            default: return false;
            }
        }
        WORD mask = 0;
        if (ch >= u'A' && ch <= u'Z') mask |= 0x0001 | 0x0100;
        else if (ch >= u'a' && ch <= u'z') mask |= 0x0002 | 0x0100;
        else if (ch >= u'0' && ch <= u'9') mask |= 0x0004 | 0x0080;
        if ((ch >= u'A' && ch <= u'F') || (ch >= u'a' && ch <= u'f')) mask |= 0x0080;
        if (ch == u' ' || ch == u'\t') mask |= 0x0008 | 0x0040;
        else if (ch == u'\r' || ch == u'\n' || ch == u'\v' || ch == u'\f') mask |= 0x0008 | 0x0020;
        else if (ch < 0x20 || ch == 0x7F) mask |= 0x0020;
        else if (ch < 0x80 && !(mask & (0x0100 | 0x0004))) mask |= 0x0010;
        return (mask & (WORD)ctype) != 0;
    }
    WINAPI HRESULT move_cset(PROPVARIANT *cset, LONG count, LONG *delta, bool is_until, int which /* 0=Move, 1=Start, 2=End */)
    {
        if (delta) {
            LONG z = 0;
            if (!re_poke(delta, z)) return E_INVALIDARG;
        }
        if (!ed) return E_CO_RELEASED;
        PROPVARIANT pv = {};
        if (!cset || !tt_probe_peek_copy(&pv, cset, sizeof pv)) return E_INVALIDARG;
        bool is_str = false;
        std::u16string chars;
        LONG ctype = 0;
        const WCHAR *src_str = nullptr;
        if (pv.vt == 8 /* VT_BSTR */) {
            is_str = true;
            src_str = pv.pwszVal;
        } else if (pv.vt == (0x4000 | 8) && pv.punkVal && tt_probe_peek_copy(&src_str, pv.punkVal, sizeof src_str)) {
            is_str = true;
        } else if (pv.vt == 3 /* VT_I4 */ || pv.vt == 22 /* VT_INT */ || pv.vt == 19 /* VT_UI4 */) {
            ctype = pv.lVal;
        } else if (pv.vt == 2 /* VT_I2 */) {
            ctype = (int16_t)(pv.lVal & 0xFFFF);
        } else {
            return E_INVALIDARG;
        }
        if (is_str && src_str) {
            size_t clen = 0;
            bool oom = false;
            if (!tt_peek_len(src_str, &clen)) return E_INVALIDARG;
            if (clen > 0 && !re_peek_u16_s(src_str, clen, chars, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        }
        if (count == 0) return S_FALSE;
        LONG lo, hi; get_bounds(lo, hi);
        int n = len(ed);
        LONG pos = (which == 1) ? lo : (which == 2 ? hi : (count > 0 ? hi : lo));
        LONG step = count > 0 ? 1 : -1;
        int64_t max_steps = count > 0 ? (int64_t)count : -(int64_t)count;
        LONG moved = 0;
        if (is_until) {
            bool found = false;
            LONG cur = pos;
            for (int64_t k = 0; k < max_steps; k++) {
                LONG idx = step > 0 ? cur : (cur - 1);
                if (idx < 0 || idx >= n) break;
                char16_t ch = ed->d.text[(size_t)idx];
                cur += step;
                if (cset_match_char(ch, is_str, chars, ctype)) {
                    moved = cur - pos;
                    if (which == 0) set_bounds(step > 0 ? idx : cur, step > 0 ? idx : cur);
                    else if (which == 1) set_bounds(step > 0 ? idx : cur, std::max(step > 0 ? idx : cur, hi));
                    else set_bounds(std::min(lo, step > 0 ? idx : cur), step > 0 ? idx : cur);
                    if (step > 0) moved = idx - pos;
                    found = true;
                    break;
                }
            }
            if (!found) return S_FALSE;
            if (delta && !re_poke(delta, moved)) return E_INVALIDARG;
            return S_OK;
        }
        LONG cur = pos;
        for (int64_t k = 0; k < max_steps; k++) {
            LONG idx = step > 0 ? cur : (cur - 1);
            if (idx < 0 || idx >= n) break;
            if (!cset_match_char(ed->d.text[(size_t)idx], is_str, chars, ctype)) break;
            cur += step;
        }
        moved = cur - pos;
        if (moved == 0) return S_FALSE;
        if (which == 0) set_bounds(cur, cur);
        else if (which == 1) set_bounds(cur, std::max(cur, hi));
        else set_bounds(std::min(lo, cur), cur);
        if (delta && !re_poke(delta, moved)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI MoveWhile(PROPVARIANT *cset, LONG count, LONG *d) override { return move_cset(cset, count, d, false, 0); }
    HRESULT WINAPI MoveStartWhile(PROPVARIANT *cset, LONG count, LONG *d) override { return move_cset(cset, count, d, false, 1); }
    HRESULT WINAPI MoveEndWhile(PROPVARIANT *cset, LONG count, LONG *d) override { return move_cset(cset, count, d, false, 2); }
    HRESULT WINAPI MoveUntil(PROPVARIANT *cset, LONG count, LONG *d) override { return move_cset(cset, count, d, true, 0); }
    HRESULT WINAPI MoveStartUntil(PROPVARIANT *cset, LONG count, LONG *d) override { return move_cset(cset, count, d, true, 1); }
    HRESULT WINAPI MoveEndUntil(PROPVARIANT *cset, LONG count, LONG *d) override { return move_cset(cset, count, d, true, 2); }
    HRESULT find_impl(WCHAR *bstr, LONG cch, LONG flags, LONG *l, int mode)
    {
        if (l) {
            LONG z = 0;
            if (!re_poke(l, z)) return E_INVALIDARG;
        }
        if (!ed) return E_CO_RELEASED;
        if (!bstr) return S_FALSE;
        size_t plen = 0;
        if (!tt_peek_len(bstr, &plen)) return E_INVALIDARG;
        if (!plen) return S_FALSE;
        int n = len(ed);
        if (n < 0 || plen > (size_t)n) return S_FALSE;
        std::u16string pat;
        bool oom = false;
        if (!re_peek_u16_s(bstr, plen, pat, &oom)) return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        LONG lo, hi; get_bounds(lo, hi);
        bool mcase = (flags & 4 /* tomMatchCase */) != 0;
        bool mword = (flags & 2 /* tomMatchWord */) != 0;
        auto eq = [&](char16_t a, char16_t b) { return mcase ? a == b : tt_downcase16_hot(a) == tt_downcase16_hot(b); };
        auto match_at = [&](int p) -> bool {
            if (p < 0 || p + (int)plen > n) return false;
            for (size_t k = 0; k < plen; k++) if (!eq(ed->d.text[(size_t)p + k], pat[k])) return false;
            if (mword) {
                if (p > 0 && is_word_char(ed->d.text[(size_t)p - 1]) && is_word_char(pat[0])) return false;
                int q = p + (int)plen;
                if (q < n && is_word_char(ed->d.text[(size_t)q]) && is_word_char(pat[plen - 1])) return false;
            }
            return true;
        };
        int found = -1;
        if (cch >= 0) {
            int start = std::min<int>((int)lo, n);
            int limit = (cch == 0) ? (lo < hi ? std::min<int>((int)hi, n) : n)
                                   : (int)std::min<int64_t>((int64_t)n, (int64_t)start + (int64_t)cch);
            for (int p = start; p + (int)plen <= limit; p++) if (match_at(p)) { found = p; break; }
        } else {
            int stop = std::min<int>((int)hi, n);
            int lowb = (int)std::max<int64_t>(0, (int64_t)stop + (int64_t)cch);
            for (int p = stop - (int)plen; p >= lowb; p--) if (match_at(p)) { found = p; break; }
        }
        if (found < 0) return S_FALSE;
        if (mode == 0) set_bounds(found, found + (LONG)plen);
        else if (mode == 1) set_bounds(found, std::max<LONG>(found, hi));
        else set_bounds(std::min<LONG>(lo, found + (LONG)plen), found + (LONG)plen);
        if (l) { LONG out_l = (LONG)plen; if (!re_poke(l, out_l)) return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI FindText(WCHAR *b, LONG c, LONG f, LONG *l) override { return find_impl(b, c, f, l, 0); }
    HRESULT WINAPI FindTextStart(WCHAR *b, LONG c, LONG f, LONG *l) override { return find_impl(b, c, f, l, 1); }
    HRESULT WINAPI FindTextEnd(WCHAR *b, LONG c, LONG f, LONG *l) override { return find_impl(b, c, f, l, 2); }
    HRESULT WINAPI Delete(LONG, LONG count, LONG *delta) override
    {
        if (delta) { LONG z = 0; if (!re_poke(delta, z)) return E_INVALIDARG; }
        if (!ed) return E_CO_RELEASED;
        tt::CtlRef<re> pin = tom_pin(ed);
        if (readonly(ed)) return E_ACCESS_DENIED_;
        LONG lo, hi; get_bounds(lo, hi);
        int n = len(ed);
        int dlo = std::min<int>((int)lo, n), dhi = std::min<int>((int)hi, n);
        if (dlo == dhi) {
            if (count > 0) dhi = (int)std::min<int64_t>((int64_t)n, (int64_t)dlo + (int64_t)count);
            else if (count < 0) dlo = (int)std::max<int64_t>(0, (int64_t)dlo + (int64_t)count);
        }
        int removed = dhi - dlo;
        if (removed > 0) {
            DeadOleGuard dead;
            push_undo_range(ed, dlo, dhi, 0, false, &dead.vec());
            replace_range(ed, dlo, dhi, doc(), &dead.vec());
            ed->modified = true;
            set_bounds(dlo, dlo);
            if (ed) doc_changed(ed);
            dead.flush();
        }
        if (delta) { LONG out_d = removed; (void)re_poke(delta, out_d); }
        return removed > 0 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP Cut(PROPVARIANT *var) override
    {
        if (!ed) return E_CO_RELEASED;
        if (readonly(ed)) return E_ACCESS_DENIED_;
        HRESULT hr = Copy(var);
        if (hr < 0) return hr;
        LONG d = 0;
        Delete(1, 0, &d);
        return S_OK;
    }
    HRESULT WINAPI Copy(PROPVARIANT *var) override
    {
        (void)var;
        if (!ed) return E_CO_RELEASED;
        int oa = ed->anchor, oc = ed->caret;
        LONG lo, hi; get_bounds(lo, hi);
        if (lo == hi) { lo = 0; hi = len(ed); }
        ed->anchor = (int)lo; ed->caret = (int)hi;
        copy_sel(ed);
        ed->anchor = oa; ed->caret = oc;
        return S_OK;
    }
    HRESULT WINAPI Paste(PROPVARIANT *, LONG fmt) override
    {
        if (!ed) return E_CO_RELEASED;
        if (readonly(ed)) return E_ACCESS_DENIED_;
        tt::CtlRef<re> pin = tom_pin(ed);
        LONG lo, hi; get_bounds(lo, hi);
        set_selection(ed, (int)lo, (int)hi);
        if (!ed) return E_CO_RELEASED;
        paste(ed, (UINT)fmt);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP CanPaste(PROPVARIANT *, LONG, LONG *pb) override
    {
        if (!ed) return E_CO_RELEASED;
        bool ok = !readonly(ed) && can_paste();
        LONG v = ok ? -1 : 0;
        if (pb && !re_poke(pb, v)) return E_INVALIDARG;
        return ok ? S_OK : S_FALSE;
    }
    HRESULT WINAPI TT_NOSP CanEdit(LONG *pb) override { if (!ed) return E_CO_RELEASED; bool ok = !readonly(ed); LONG v = ok ? -1 : 0; if (pb && !re_poke(pb, v)) return E_INVALIDARG; return ok ? S_OK : S_FALSE; }
    HRESULT WINAPI ChangeCase(LONG) override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI TT_NOSP GetPoint(LONG, LONG *x, LONG *y) override { LONG z = 0; if (x && !re_poke(x, z)) return E_INVALIDARG; if (y && !re_poke(y, z)) return E_INVALIDARG; return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI SetPoint(LONG, LONG, LONG, LONG) override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI ScrollIntoView(LONG bStart) override
    {
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        ensure_layout(ed);
        scroll_to(ed, (int)(bStart ? lo : hi));
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetEmbeddedObject(tt::IUnknown **ppv) override { tt::IUnknown *z = nullptr; if (ppv && !re_poke(ppv, z)) return E_INVALIDARG; return ed ? S_FALSE : E_CO_RELEASED; }
    /* ITextSelection extra methods */
    HRESULT WINAPI GetFlags(LONG *f) override { if (!f) return E_INVALIDARG; if (!ed) return E_CO_RELEASED; return re_poke(f, sel_flags) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetFlags(LONG f) override { if (!ed) return E_CO_RELEASED; sel_flags = f; return S_OK; }
    HRESULT WINAPI TT_NOSP GetType(LONG *t) override
    {
        if (!t) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        LONG lo, hi; get_bounds(lo, hi);
        LONG out = (lo == hi) ? 1 /* tomSelectionIP */ : 2 /* tomSelectionNormal */;
        return re_poke(t, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP MoveLeft(LONG unit, LONG count, LONG extend, LONG *d) override
    {
        LONG neg = (count == (-2147483647 - 1)) ? 2147483647 : -count;
        return extend ? MoveStart(unit, neg, d) : Move(unit, neg, d);
    }
    HRESULT WINAPI TT_NOSP MoveRight(LONG unit, LONG count, LONG extend, LONG *d) override { return extend ? MoveEnd(unit, count, d) : Move(unit, count, d); }
    HRESULT WINAPI TT_NOSP MoveUp(LONG, LONG, LONG, LONG *d) override { LONG z = 0; if (d && !re_poke(d, z)) return E_INVALIDARG; return ed ? S_FALSE : E_CO_RELEASED; }
    HRESULT WINAPI MoveDown(LONG, LONG, LONG, LONG *d) override { LONG z = 0; if (d && !re_poke(d, z)) return E_INVALIDARG; return ed ? S_FALSE : E_CO_RELEASED; }
    HRESULT WINAPI TT_NOSP HomeKey(LONG, LONG extend, LONG *d) override { LONG z = 0; if (d && !re_poke(d, z)) return E_INVALIDARG; if (!ed) return E_CO_RELEASED; LONG lo, hi; get_bounds(lo, hi); set_bounds(0, extend ? hi : 0); return S_OK; }
    HRESULT WINAPI TT_NOSP EndKey(LONG, LONG extend, LONG *d) override { LONG z = 0; if (d && !re_poke(d, z)) return E_INVALIDARG; if (!ed) return E_CO_RELEASED; LONG lo, hi; get_bounds(lo, hi); LONG e = len(ed); set_bounds(extend ? lo : e, e); return S_OK; }
    HRESULT WINAPI TypeText(WCHAR *bstr) override { return SetText(bstr); }
};

static void tom_range_addref(TomRange *r) { if (r) r->AddRef(); }
static void tom_range_release(TomRange *r) { if (r) r->Release(); }
static void tom_range_bounds(const TomRange *r, LONG &lo, LONG &hi, bool &is_sel)
{
    if (!r) { lo = hi = 0; is_sel = false; return; }
    r->get_bounds(lo, hi);
    is_sel = r->is_sel;
}
void tom_on_replace(re *e, int lo, int hi, int ins_len)
{
    if (!e || e->tom_children.empty()) return;
    LONG d = (LONG)ins_len - (LONG)(hi - lo);
    auto adj = [lo, hi, d](LONG p) -> LONG {
        if (p > hi) return p + d;
        if (p > lo) return lo;
        return p;
    };
    for (void *vp : e->tom_children) {
        auto *ch = (TomChild *)vp;
        if (!ch || !ch->is_range) continue;
        auto *r = static_cast<TomRange *>(ch);
        if (r->is_sel) continue;
        r->start_cp = adj(r->start_cp);
        r->end_cp = adj(r->end_cp);
        if (r->end_cp < r->start_cp) r->end_cp = r->start_cp;
    }
}
void re_ole_unwind_release(void *p)
{
    if (p && tt_probe_com_slots(p, { 2 }, false)) { tt::AppCall app; ((tt::IUnknown *)p)->Release(); }
}
void re_ole_draw(re *e, HDC dc, int char_idx, int x, int y)
{
    if (!e || !dc || e->ole_objs.empty()) return;
    size_t obj_idx = ole_lower_bound(e, char_idx);
    if (obj_idx >= e->ole_objs.size() || e->ole_pos[obj_idx] != char_idx || !e->ole_objs[obj_idx]) return;
    re_ole_item it = e->ole_objs[obj_idx]->item;
    if (!it.poleobj || !tt_probe_com_iface(it.poleobj, 3, true)) return;
    tt_tom::IViewObject_ *vo = nullptr;
    HRESULT qhr;
    tt::UnwindUndo vo_hold(nullptr, re_ole_unwind_release);
    {
        tt::UnwindUndo obj_undo(nullptr, re_ole_unwind_release);
        { tt::AppCall app; it.poleobj->AddRef(); }
        obj_undo.held(it.poleobj);
        qhr = re_qi_guest(it.poleobj, tt_tom::IID_IViewObject_, &vo);
        if (qhr >= 0 && vo) vo_hold.held(vo);
        obj_undo.end();
    }
    re_ole_unwind_release(it.poleobj);
    if (qhr < 0 || !vo) return;
    if (!tt_probe_com_slots(vo, { 3 })) {
        vo_hold.end();
        re_ole_unwind_release(vo);
        return;
    }
    UI("gdi32", GetDeviceCaps, int (WINAPI *)(HDC, int));
    UI("gdi32", SaveDC, int (WINAPI *)(HDC));
    UI("gdi32", RestoreDC, BOOL (WINAPI *)(HDC, int));
    int dpix = GetDeviceCaps_ ? GetDeviceCaps_(dc, 88 /* LOGPIXELSX */) : 96;
    int dpiy = GetDeviceCaps_ ? GetDeviceCaps_(dc, 90 /* LOGPIXELSY */) : 96;
    int w = (int)(((int64_t)it.cx * dpix + (it.cx >= 0 ? 1270 : -1270)) / 2540);
    int h = (int)(((int64_t)it.cy * dpiy + (it.cy >= 0 ? 1270 : -1270)) / 2540);
    auto *gbounds = (RECT *)tt_heap_alloc(sizeof(RECT), false);
    if (!gbounds) { vo_hold.end(); re_ole_unwind_release(vo); return; }
    tt::UnwindUndo gb_undo(gbounds, tt_heap_free);
    *gbounds = { x, y, x + w, y + h };
    int saved_dc = SaveDC_ ? SaveDC_(dc) : 0;
    struct OleDcRestore {
        HDC dc; int saved;
        static void cleanup(void *x)
        {
            auto *r = static_cast<OleDcRestore *>(x);
            if (!r) return;
            if (r->saved) { UI("gdi32", RestoreDC, BOOL (WINAPI *)(HDC, int)); if (RestoreDC_) RestoreDC_(r->dc, r->saved); }
            delete r;
        }
    };
    auto *odr = saved_dc ? new (std::nothrow) OleDcRestore{ dc, saved_dc } : nullptr;
    tt::UnwindUndo dc_undo(odr, OleDcRestore::cleanup);
    { tt::AppCall app; vo->Draw(it.dvaspect ? it.dvaspect : 1u, -1, nullptr, nullptr, nullptr, dc, gbounds, nullptr, nullptr, 0); }
    dc_undo.end();
    gb_undo.end();
    tt_heap_free(gbounds);
    vo_hold.end();
    if (odr) OleDcRestore::cleanup(odr);
    else if (saved_dc && RestoreDC_) RestoreDC_(dc, saved_dc);
    re_ole_unwind_release(vo);
}

struct TomStoryEnum final : tt::Com<TomStoryEnum, tt_tom::IEnumVARIANT_re>, TomChild {
    ULONG pos_ = 0;
    explicit TomStoryEnum(re *e, ULONG start = 0) : TomChild(e), pos_(start) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_tom::IID_IEnumVARIANT_re }); }
    HRESULT WINAPI Next(ULONG celt, void *rgVar, ULONG *fetched) override
    {
        if (fetched) {
            ULONG z = 0;
            if (!tt_mem_writable(fetched, sizeof(*fetched)) || !tt_probe_poke_copy(fetched, &z, sizeof(z))) return E_INVALIDARG;
        }
        if (celt > 1 && !fetched) return E_INVALIDARG;
        if (celt == 0) return S_OK;
        size_t sz = 0;
        if (!rgVar || !tt::checked_mul((size_t)celt, sizeof(TomVariant), &sz) || !tt_mem_writable(rgVar, sz)) return E_INVALIDARG;
        if (!ed || pos_ >= 1) return S_FALSE;
        auto *rng = new (std::nothrow) TomRange(ed, false, 0, len(ed) + ((ed->text_mode & TM_RICHTEXT) ? 1 : 0));
        if (!rng) return E_OUTOFMEMORY;
        TomVariant v{};
        v.vt = 9 /* VT_DISPATCH */;
        v.pdispVal = static_cast<tt_tom::ITextRange_ *>(rng);
        if (!tt_probe_poke_copy(rgVar, &v, sizeof(v))) {
            rng->Release();
            return E_INVALIDARG;
        }
        pos_ = 1;
        if (fetched) { ULONG one = 1; (void)tt_probe_poke_copy(fetched, &one, sizeof(one)); }
        return celt == 1 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (!ed || pos_ >= 1) return celt == 0 ? S_OK : S_FALSE;
        if (celt <= 1) { pos_ += celt; return S_OK; }
        pos_ = 1;
        return S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(tt_tom::IEnumVARIANT_re **pp) override
    {
        tt_tom::IEnumVARIANT_re *z = nullptr;
        if (!re_poke(pp, z)) return E_INVALIDARG;
        auto *cl = new (std::nothrow) TomStoryEnum(ed, pos_);
        if (!cl) return E_OUTOFMEMORY;
        tt_tom::IEnumVARIANT_re *iface = cl;
        if (!re_poke(pp, iface)) { cl->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

struct TomStoryRanges final : tt::Com<TomStoryRanges, tt_tom::ITextStoryRanges_>, TomChild {
    explicit TomStoryRanges(re *e) : TomChild(e) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_tom::IID_ITextStoryRanges, &tt_tom::IID_IDispatch }); }
    HRESULT WINAPI TT_NOSP GetTypeInfoCount(UINT *pct) override { UINT v = 1; if (!pct || !tt_mem_writable(pct, sizeof(*pct)) || !tt_probe_poke_copy(pct, &v, sizeof(v))) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, DWORD, tt_tom::ITypeInfo_ **pp) override { return tom_get_typeinfo(tt_tom::IID_ITextStoryRanges, i, pp); }
    HRESULT WINAPI TT_NOSP GetIDsOfNames(const GUID &riid, WCHAR **names, UINT cnt, DWORD, LONG *ids) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        static const TomDispEntry k_sr[] = { { "Item", 0 }, { "Count", 1 } };
        return tom_disp_lookup(k_sr, sizeof(k_sr) / sizeof(k_sr[0]), names, cnt, ids);
    }
    HRESULT WINAPI Invoke(LONG id, const GUID &riid, DWORD, WORD, void *dp, void *res, void *, UINT *) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        if (id == 1) { LONG c = 0; HRESULT hr = GetCount(&c); return hr < 0 ? hr : tom_ret_long(res, c); }
        if (id == 0) { LONG idx = 1; tom_arg_long(dp, 0, &idx); tt_tom::ITextRange_ *r = nullptr; HRESULT hr = Item(idx, &r); return hr < 0 ? hr : tom_ret_disp(res, r); }
        return (HRESULT)0x80020003u;
    }
    HRESULT WINAPI NewEnum(tt::IUnknown **ppunk) override
    {
        tt::IUnknown *z = nullptr;
        if (!re_poke(ppunk, z)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        auto *en = new (std::nothrow) TomStoryEnum(ed);
        if (!en) return E_OUTOFMEMORY;
        tt::IUnknown *iface = static_cast<tt_tom::IEnumVARIANT_re *>(en);
        if (!re_poke(ppunk, iface)) { en->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI Item(LONG index, tt_tom::ITextRange_ **ppRange) override
    {
        tt_tom::ITextRange_ *z = nullptr;
        if (!re_poke(ppRange, z)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        if (index != 1) return E_INVALIDARG;
        auto *rng = new (std::nothrow) TomRange(ed, false, 0, len(ed) + ((ed->text_mode & TM_RICHTEXT) ? 1 : 0));
        if (!rng) return E_OUTOFMEMORY;
        tt_tom::ITextRange_ *iface = rng;
        if (!re_poke(ppRange, iface)) { rng->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetCount(LONG *pCount) override
    {
        if (!pCount || !tt_mem_writable(pCount, sizeof(*pCount))) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        LONG one = 1;
        return re_poke(pCount, one) ? S_OK : E_INVALIDARG;
    }
};

struct TomDocAdapter final : tt_tom::ITextDocument2Old_ {
    re *ed;
    re_IUnknown *outer;
    float def_tab = 36.0f;
    TomDocAdapter(re *e, re_IUnknown *o) : ed(e), outer(o) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return re_outer_qi(outer, tt_refiid_ptr(iid), out); }
    ULONG WINAPI TT_NOSP AddRef() override { return re_outer_addref(outer); }
    ULONG WINAPI TT_NOSP Release() override { return re_outer_release(outer); }
    HRESULT WINAPI TT_NOSP GetTypeInfoCount(UINT *pct) override { UINT v = 1; if (!pct || !tt_mem_writable(pct, sizeof(*pct)) || !tt_probe_poke_copy(pct, &v, sizeof(v))) return E_INVALIDARG; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT i, DWORD, tt_tom::ITypeInfo_ **pp) override { return tom_get_typeinfo(tt_tom::IID_ITextDocument, i, pp); }
    HRESULT WINAPI TT_NOSP GetIDsOfNames(const GUID &riid, WCHAR **names, UINT cnt, DWORD, LONG *ids) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        static const TomDispEntry k_td[] = {
            { "Name", 0 }, { "Selection", 1 }, { "StoryCount", 2 }, { "StoryRanges", 3 },
            { "Saved", 4 }, { "DefaultTabStop", 5 }, { "New", 6 }, { "Freeze", 7 }, { "Unfreeze", 8 }
        };
        return tom_disp_lookup(k_td, sizeof(k_td) / sizeof(k_td[0]), names, cnt, ids);
    }
    HRESULT WINAPI Invoke(LONG id, const GUID &riid, DWORD, WORD flags, void *dp, void *res, void *, UINT *) override
    {
        if (HRESULT ihr = tom_check_iid_null(riid); ihr < 0) return ihr;
        bool is_put = (flags & (4 | 8)) != 0;
        LONG lv = 0; float fv = 0.0f; HRESULT hr = S_OK;
        switch (id) {
        case 0: { WCHAR *b = nullptr; hr = GetName(&b); return hr < 0 ? hr : tom_ret_bstr(res, b); }
        case 1: { tt_tom::ITextSelection_ *s = nullptr; hr = GetSelection(&s); return hr < 0 ? hr : tom_ret_disp(res, s); }
        case 2: return (hr = GetStoryCount(&lv)) < 0 ? hr : tom_ret_long(res, lv);
        case 3: { void *sr = nullptr; hr = GetStoryRanges(&sr); return hr < 0 ? hr : tom_ret_disp(res, static_cast<tt::IUnknown *>(sr)); }
        case 4: return is_put ? (tom_arg_long(dp, 0, &lv) ? SetSaved(lv) : (HRESULT)0x80020005u) : ((hr = GetSaved(&lv)) < 0 ? hr : tom_ret_long(res, lv));
        case 5: return is_put ? (tom_arg_float(dp, 0, &fv) ? SetDefaultTabStop(fv) : (HRESULT)0x80020005u) : ((hr = GetDefaultTabStop(&fv)) < 0 ? hr : tom_ret_float(res, fv));
        case 6: return New();
        case 7: return (hr = Freeze(&lv)) < 0 ? hr : tom_ret_long(res, lv);
        case 8: return (hr = Unfreeze(&lv)) < 0 ? hr : tom_ret_long(res, lv);
        default: return (HRESULT)0x80020003u;
        }
    }
    HRESULT WINAPI TT_NOSP GetName(WCHAR **name) override { WCHAR *z = nullptr; if (!re_poke(name, z)) return E_INVALIDARG; return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI GetSelection(tt_tom::ITextSelection_ **sel) override
    {
        tt_tom::ITextSelection_ *z = nullptr;
        if (!re_poke(sel, z)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        if (!ed->tom_sel) {
            ed->tom_sel = new (std::nothrow) TomRange(ed, true);
            if (!ed->tom_sel) return E_OUTOFMEMORY;
        }
        auto *r = (TomRange *)ed->tom_sel;
        r->AddRef();
        tt_tom::ITextSelection_ *iface = static_cast<tt_tom::ITextSelection_ *>(r);
        if (!re_poke(sel, iface)) { r->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetStoryCount(LONG *cnt) override { if (!cnt || !tt_mem_writable(cnt, sizeof *cnt)) return E_INVALIDARG; if (!ed) return E_CO_RELEASED; LONG one = 1; return re_poke(cnt, one) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI GetStoryRanges(void **s) override
    {
        void *z = nullptr;
        if (!re_poke(s, z)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        auto *sr = new (std::nothrow) TomStoryRanges(ed);
        if (!sr) return E_OUTOFMEMORY;
        void *iface = static_cast<tt_tom::ITextStoryRanges_ *>(sr);
        if (!re_poke(s, iface)) { sr->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetSaved(LONG *val) override { if (!val || !tt_mem_writable(val, sizeof *val)) return E_INVALIDARG; if (!ed) return E_CO_RELEASED; LONG out = ed->modified ? 0 : -1; return re_poke(val, out) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetSaved(LONG val) override { if (!ed) return E_CO_RELEASED; ed->modified = (val == 0); return S_OK; }
    HRESULT WINAPI GetDefaultTabStop(float *val) override { if (!val || !tt_mem_writable(val, sizeof *val)) return E_INVALIDARG; if (!ed) return E_CO_RELEASED; return re_poke(val, def_tab) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetDefaultTabStop(float val) override { if (!ed) return E_CO_RELEASED; if (!(val > 0.0f) || !std::isfinite(val)) return E_INVALIDARG; def_tab = val; return S_OK; }
    HRESULT WINAPI New() override { if (!ed) return E_CO_RELEASED; tt::CtlRef<re> pin = tom_pin(ed); tom_close_doc_file(ed); set_document(ed, doc(), false); if (ed) ed->modified = false; return S_OK; }
    HRESULT WINAPI Open(PROPVARIANT *var, LONG flags, LONG cp) override
    {
        if (!ed) return E_CO_RELEASED;
        const WCHAR *fname = nullptr;
        if (!tom_doc_filename(var, &fname)) return E_INVALIDARG;

        UI("kernel32", CreateFileW, HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
        UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
        UI("kernel32", GetLastError, DWORD (WINAPI *)());
        if (!CreateFileW_ || !CloseHandle_) return E_FAIL;

        DWORD access = (flags & 0x100 /* tomReadOnly */) ? 0x80000000u : (0x80000000u | 0x40000000u);
        DWORD share = 3u; /* FILE_SHARE_READ | FILE_SHARE_WRITE */
        if (flags & 0x200 /* tomShareDenyRead */) share &= ~1u;
        if (flags & 0x400 /* tomShareDenyWrite */) share &= ~2u;
        DWORD disp = 4u; /* default: OPEN_ALWAYS */
        switch (flags & 0xF0) {
        case 0x10: disp = 1u; break; /* tomCreateNew -> CREATE_NEW */
        case 0x20: disp = 2u; break; /* tomCreateAlways -> CREATE_ALWAYS */
        case 0x30: disp = 3u; break; /* tomOpenExisting -> OPEN_EXISTING */
        case 0x40: disp = 4u; break; /* tomOpenAlways -> OPEN_ALWAYS */
        case 0x50: disp = 5u; break; /* tomTruncateExisting -> TRUNCATE_EXISTING */
        default: break;
        }
        HANDLE hf = CreateFileW_(fname, access, share, nullptr, disp, 0x80u /* FILE_ATTRIBUTE_NORMAL */, nullptr);
        if (hf == (HANDLE)(INT_PTR)-1 || !hf) {
            DWORD err = GetLastError_ ? GetLastError_() : 2u;
            return (HRESULT)(0x80070000u | (err & 0xFFFFu));
        }
        tt::TryBuf raw;
        std::unique_ptr<char[]> buf(new (std::nothrow) char[65536]);
        if (!buf) { CloseHandle_(hf); return E_OUTOFMEMORY; }
        DWORD got = 0;
        while (tt_file_read_host(hf, buf.get(), 65536, &got, nullptr) && got > 0) {
            if (!raw.append(buf.get(), got)) { CloseHandle_(hf); return E_OUTOFMEMORY; }
        }
        bool keep_open = (flags & (0x200 /* tomShareDenyRead */ | 0x400 /* tomShareDenyWrite */)) != 0;
        if (!ed) { CloseHandle_(hf); return E_CO_RELEASED; }
        tom_close_doc_file(ed);
        if (keep_open) ed->doc_file = hf;
        else CloseHandle_(hf);
        tt::CtlRef<re> pin = tom_pin(ed);

        bool paste = (flags & 0x1000 /* tomPasteFile */) != 0;
        if (is_rtf(raw.data(), raw.size()) && (flags & 0xF) != 2 /* tomText */) {
            load_rtf(ed, raw.data(), raw.size(), paste, false);
            return S_OK;
        }
        std::u16string text;
        const unsigned char *rp = (const unsigned char *)raw.data();
        if (raw.size() >= 2 && rp[0] == 0xFF && rp[1] == 0xFE) {
            size_t nch = (raw.size() - 2) / 2;
            if (nch) {
                size_t pbytes = 0;
                if (nch > text.max_size() ||
                    __builtin_mul_overflow(nch + 1, sizeof(char16_t), &pbytes) ||
                    !tt::try_alloc_probe(pbytes))
                    return E_OUTOFMEMORY;
                text.resize(nch);
                memcpy(&text[0], raw.data() + 2, nch * sizeof(char16_t));
            }
        } else {
            size_t off = (raw.size() >= 3 && rp[0] == 0xEF && rp[1] == 0xBB && rp[2] == 0xBF) ? 3 : 0;
            UINT use_cp = (cp == 65001 || off == 3) ? 65001u : (UINT)(cp > 0 ? cp : 0);
            size_t slen = raw.size() - off;
            if (slen > 0) {
                size_t est_bytes = 0;
                if (slen > text.max_size() ||
                    __builtin_mul_overflow(slen, 2 * sizeof(char16_t), &est_bytes) ||
                    __builtin_add_overflow(est_bytes, sizeof(char16_t), &est_bytes) ||
                    !tt::try_alloc_probe(est_bytes))
                    return E_OUTOFMEMORY;
                text = cp_decode(use_cp, raw.data() + off, slen);
            }
        }
        raw = tt::TryBuf{};
        if (paste) insert_text(ed, text, false, false, false);
        else { set_document(ed, text_doc(ed, text), false); if (ed) ed->modified = false; }
        return S_OK;
    }
    HRESULT WINAPI Save(PROPVARIANT *var, LONG flags, LONG cp) override
    {
        if (!ed) return E_CO_RELEASED;
        const WCHAR *fname = nullptr;
        if (!tom_doc_filename(var, &fname)) return E_INVALIDARG;

        UI("kernel32", CreateFileW, HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE));
        UI("kernel32", CloseHandle, BOOL (WINAPI *)(HANDLE));
        UI("kernel32", GetLastError, DWORD (WINAPI *)());
        if (!CreateFileW_ || !CloseHandle_) return E_FAIL;

        DWORD disp = 2u; /* CREATE_ALWAYS default */
        switch (flags & 0xF0) {
        case 0x10: disp = 1u; break; /* tomCreateNew */
        case 0x20: disp = 2u; break; /* tomCreateAlways */
        case 0x30: disp = 3u; break; /* tomOpenExisting */
        case 0x40: disp = 4u; break; /* tomOpenAlways */
        case 0x50: disp = 5u; break; /* tomTruncateExisting */
        default: break;
        }
        std::string payload;
        if ((flags & 0xF) == 1 /* tomRTF */) {
            payload = rtf_write(ed->d, 0, len(ed));
        } else if (cp == 1200) {
            std::u16string txt = range_text(ed, 0, len(ed), true, true);
            payload.push_back((char)0xFF);
            payload.push_back((char)0xFE);
            if (!txt.empty()) payload.append(reinterpret_cast<const char *>(txt.data()), txt.size() * 2);
        } else {
            std::u16string txt = range_text(ed, 0, len(ed), true, true);
            UINT use_cp = (cp == 65001) ? 65001u : (UINT)(cp > 0 ? cp : 0);
            payload = cp_encode(use_cp, txt);
        }
        if (disp == 2u) {
            if (DWORD err = tt_save_file(fname, payload.data(), payload.size(), 1 /* FILE_SHARE_READ */)) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
            ed->modified = false;
            return S_OK;
        }
        HANDLE hf = CreateFileW_(fname, 0x40000000u /* GENERIC_WRITE */, 1u /* FILE_SHARE_READ */, nullptr, disp == 5u ? 3u /* OPEN_EXISTING, cut last */ : disp, 0x80u, nullptr);
        if (hf == (HANDLE)(INT_PTR)-1 || !hf) {
            DWORD err = GetLastError_ ? GetLastError_() : 5u;
            return (HRESULT)(0x80070000u | (err & 0xFFFFu));
        }
        if (disp == 5u) {
            DWORD err = tt_save_handle(hf, false, payload.data(), payload.size());
            CloseHandle_(hf);
            if (err) return (HRESULT)(0x80070000u | (err & 0xFFFFu));
            ed->modified = false;
            return S_OK;
        }
        size_t off = 0;
        while (off < payload.size()) {
            DWORD chunk = (DWORD)std::min<size_t>(payload.size() - off, 0x100000u);
            DWORD wrote = 0;
            if (!tt_file_write_host(hf, payload.data() + off, chunk, &wrote, nullptr) || wrote == 0) {
                DWORD err = GetLastError_ ? GetLastError_() : 29u;
                CloseHandle_(hf);
                return (HRESULT)(0x80070000u | (err & 0xFFFFu));
            }
            off += wrote;
        }
        const DWORD late = tt_handle_close_error(hf);
        CloseHandle_(hf);
        if (late) return (HRESULT)(0x80070000u | late);
        if (ed) ed->modified = false;
        return S_OK;
    }
    HRESULT WINAPI Freeze(LONG *cnt) override
    {
        if (cnt && !tt_mem_writable(cnt, sizeof *cnt)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        ed->freeze_count++;
        if (cnt && !re_poke(cnt, ed->freeze_count)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI Unfreeze(LONG *cnt) override
    {
        if (cnt && !tt_mem_writable(cnt, sizeof *cnt)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        if (ed->freeze_count > 0) ed->freeze_count--;
        if (cnt && !re_poke(cnt, ed->freeze_count)) return E_INVALIDARG;
        return ed->freeze_count == 0 ? S_OK : S_FALSE;
    }
    HRESULT WINAPI BeginEditCollection() override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI EndEditCollection() override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI Undo(LONG cnt, LONG *prop) override
    {
        if (prop && !tt_mem_writable(prop, sizeof *prop)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        tt::CtlRef<re> pin = tom_pin(ed);
        LONG z = 0;
        if (cnt == 0 /* tomFalse */) {
            ed->undo_disabled = true;
            ed->undo_suspended = false;
            ed->last_undo_status = false;
            ed->last_redo_status = false;
            ed->undo_fresh = false;
            re_ole_clear_undo(ed);
            ed->typing = false;
            if (prop && !re_poke(prop, z)) return E_INVALIDARG;
            return S_OK;
        }
        if (cnt == -1 /* tomTrue */) {
            if (ed->undo_disabled) {
                ed->undo_disabled = false;
                if (!ed->undo_limit) ed->undo_limit = 100;
            }
            ed->last_undo_status = true;
            if (prop && !re_poke(prop, z)) return E_INVALIDARG;
            return S_FALSE;
        }
        if (cnt == -9999995 /* tomSuspend */) {
            if (!ed->undo_disabled) ed->undo_suspended = true;
            if (prop && !re_poke(prop, z)) return E_INVALIDARG;
            return S_FALSE;
        }
        if (cnt == -9999994 /* tomResume */) {
            ed->undo_suspended = false;
            ed->undo_disabled = false;
            if (!ed->undo_limit) ed->undo_limit = 100;
            if (prop && !re_poke(prop, z)) return E_INVALIDARG;
            return S_FALSE;
        }
        LONG done = 0;
        if (cnt > 0 && !ed->undo_disabled && !ed->undo_suspended) {
            if (ed->undo.empty()) {
                if (ed->last_undo_status || ed->undo_fresh) done = cnt;
            } else {
                for (LONG i = 0; i < cnt && ed && !ed->undo.empty() && do_undo(ed, false); i++) done++;
            }
        }
        if (prop && !re_poke(prop, done)) return E_INVALIDARG;
        return (cnt > 0 && done == cnt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Redo(LONG cnt, LONG *prop) override
    {
        if (prop && !tt_mem_writable(prop, sizeof *prop)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        tt::CtlRef<re> pin = tom_pin(ed);
        LONG done = 0;
        if (cnt > 0 && !ed->undo_disabled && !ed->undo_suspended) {
            if (ed->redo.empty()) {
                if (ed->last_redo_status) done = 1;
            } else {
                for (LONG i = 0; i < cnt && ed && !ed->redo.empty() && do_undo(ed, true); i++) done++;
            }
        }
        if (prop && !re_poke(prop, done)) return E_INVALIDARG;
        return (cnt >= 0 && done == cnt) ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Range(LONG cp1, LONG cp2, tt_tom::ITextRange_ **range) override
    {
        tt_tom::ITextRange_ *z = nullptr;
        if (!re_poke(range, z)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        auto *r = new (std::nothrow) TomRange(ed, false, cp1, cp2);
        if (!r) return E_OUTOFMEMORY;
        tt_tom::ITextRange_ *iface = static_cast<tt_tom::ITextRange_ *>(r);
        if (!re_poke(range, iface)) { r->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI RangeFromPoint(LONG, LONG, tt_tom::ITextRange_ **range) override { return Range(0, 0, range); }
    /* ITextDocument2Old */
    HRESULT WINAPI AttachMsgFilter(tt::IUnknown *filter) override
    {
        if (!ed) return E_CO_RELEASED;
        if (filter && !tt_probe_com_iface(filter, 3, true)) return E_INVALIDARG;
        ReOuterPin outer_pin(outer);
        if (!ed) return E_CO_RELEASED;
        tt::CtlRef<re> pin = tom_pin(ed);
        tt::UnwindUndo flt_undo(nullptr, re_ole_unwind_release);
        if (filter) {
            { tt::AppCall app; filter->AddRef(); }
            flt_undo.held(filter);
        }
        if (!ed) {
            flt_undo.end();
            if (filter && tt_probe_com_iface(filter, 3, true)) { tt::AppCall app; filter->Release(); }
            return E_CO_RELEASED;
        }
        tt::IUnknown *old = ed->msg_filter;
        ed->msg_filter = filter;
        flt_undo.end();
        if (old && tt_probe_com_iface(old, 3, true)) { tt::AppCall app; old->Release(); }
        return S_OK;
    }
    HRESULT WINAPI SetEffectColor(LONG, DWORD) override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI TT_NOSP GetEffectColor(LONG, DWORD *cr) override
    {
        DWORD z = 0;
        if (cr && !re_poke(cr, z)) return E_INVALIDARG;
        return ed ? S_OK : E_CO_RELEASED;
    }
    HRESULT WINAPI TT_NOSP GetCaretType(LONG *t) override
    {
        LONG z = 0;
        if (t && !re_poke(t, z)) return E_INVALIDARG;
        return ed ? S_OK : E_CO_RELEASED;
    }
    HRESULT WINAPI SetCaretType(LONG) override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI TT_NOSP GetImmContext(LONG *c) override
    {
        LONG z = 0;
        if (c && !re_poke(c, z)) return E_INVALIDARG;
        return ed ? S_OK : E_CO_RELEASED;
    }
    HRESULT WINAPI ReleaseImmContext(LONG) override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI GetPreferredFont(LONG, LONG, LONG, LONG, LONG cur_sz, WCHAR **b, LONG *pf, LONG *nsz) override
    {
        WCHAR *zw = nullptr; LONG zl = 0;
        if (b && !re_poke(b, zw)) return E_INVALIDARG;
        if (pf && !re_poke(pf, zl)) return E_INVALIDARG;
        if (nsz && !re_poke(nsz, zl)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        std::u16string face = interned(ed->def_cf.face);
        if (face.empty()) face = u"System";
        WCHAR *bs = nullptr;
        if (b) {
            bs = tt_alloc_bstr(face);
            if (!bs) return E_OUTOFMEMORY;
            if (!re_poke(b, bs)) { tt_SysFreeString(bs); return E_INVALIDARG; }
        }
        LONG pitch = ed->def_cf.pitch;
        LONG sz = cur_sz > 0 ? cur_sz : (ed->def_cf.height / 20);
        if (pf && !re_poke(pf, pitch)) {
            if (bs) { (void)re_poke(b, zw); tt_SysFreeString(bs); }
            return E_INVALIDARG;
        }
        if (nsz && !re_poke(nsz, sz)) {
            if (bs) { (void)re_poke(b, zw); tt_SysFreeString(bs); }
            return E_INVALIDARG;
        }
        return S_OK;
    }
    HRESULT WINAPI GetNotificationMode(LONG *m) override
    {
        LONG z = 0;
        if (m && !re_poke(m, z)) return E_INVALIDARG;
        return ed ? S_OK : E_CO_RELEASED;
    }
    HRESULT WINAPI SetNotificationMode(LONG) override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI TT_NOSP GetClientRect(LONG, LONG *l, LONG *t, LONG *r, LONG *b) override
    {
        LONG z = 0;
        if ((l && !re_poke(l, z)) || (t && !re_poke(t, z)) || (r && !re_poke(r, z)) || (b && !re_poke(b, z)))
            return E_INVALIDARG;
        return ed ? S_OK : E_CO_RELEASED;
    }
    HRESULT WINAPI GetSelectionEx(tt_tom::ITextSelection_ **sel) override { return GetSelection(sel); }
    HRESULT WINAPI TT_NOSP GetWindow(LONG *h) override
    {
        if (!h || !tt_mem_writable(h, sizeof *h)) return E_INVALIDARG;
        if (!ed) return E_CO_RELEASED;
        LONG out = (LONG)(INT_PTR)ed->hwnd;
        return re_poke(h, out) ? S_OK : E_INVALIDARG;
    }
    HRESULT WINAPI TT_NOSP GetFEFlags(LONG *f) override
    {
        LONG z = 0;
        if (f && !re_poke(f, z)) return E_INVALIDARG;
        return ed ? S_OK : E_CO_RELEASED;
    }
    HRESULT WINAPI UpdateWindow() override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI TT_NOSP CheckTextLimit(LONG, LONG *ex) override
    {
        LONG z = 0;
        if (ex && !re_poke(ex, z)) return E_INVALIDARG;
        return ed ? S_OK : E_CO_RELEASED;
    }
    HRESULT WINAPI IMEInProgress(LONG) override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI SysBeep() override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI Update(LONG) override { return ed ? S_OK : E_CO_RELEASED; }
    HRESULT WINAPI Notify(LONG) override { return ed ? S_OK : E_CO_RELEASED; }
};

void tom_doc_destroy(TomDocAdapter *d) { delete d; }

/* Shared IRichEditOle methods (used by both windowed re_ole_host and windowless text_services) */
HRESULT WINAPI ole_qi(re_IRichEditOle *iface, const GUID *iid, void **out) { return re_outer_qi(iface->outer, iid, out); }
ULONG WINAPI TT_NOSP ole_addref(re_IRichEditOle *iface) { return re_outer_addref(iface->outer); }
ULONG WINAPI ole_release(re_IRichEditOle *iface) { return re_outer_release(iface->outer); }
HRESULT WINAPI ole_GetClientSite(re_IRichEditOle *iface, void **pp)
{
    void *z = nullptr;
    if (!re_poke(pp, z)) return E_POINTER;
    if (!iface->ed) return E_CO_RELEASED;
    auto *cs = new (std::nothrow) ClientSite(iface->ed);
    if (!cs) return E_OUTOFMEMORY;
    void *res = static_cast<tt_tom::IOleClientSite_ *>(cs);
    if (!re_poke(pp, res)) { cs->Release(); return E_POINTER; }
    return S_OK;
}
LONG WINAPI ole_GetObjectCount(re_IRichEditOle *iface) { return iface->ed ? (LONG)iface->ed->ole_objs.size() : 0; }
LONG WINAPI ole_GetLinkCount(re_IRichEditOle *iface)
{
    if (!iface->ed) return 0;
    LONG n = 0;
    for (const re_ole_entry *en : iface->ed->ole_objs) if (en && (en->item.flags & 0x80000000u /* REO_LINK */)) n++;
    return n;
}
HRESULT WINAPI ole_GetObject(re_IRichEditOle *iface, LONG iob, void *p, DWORD flags)
{
    tt_tom::REOBJECT_ in_reo = {};
    if (!p || !tt_mem_readable(p, sizeof(tt_tom::REOBJECT_)) || !tt_mem_writable(p, sizeof(tt_tom::REOBJECT_)) ||
        !tt_probe_peek_copy(&in_reo, p, sizeof(in_reo)))
        return E_INVALIDARG;
    if (in_reo.cbStruct != sizeof(tt_tom::REOBJECT_)) return E_INVALIDARG;
    re *e = iface->ed;
    if (!e || e->dead) return E_CO_RELEASED;
    ReOuterPin outer_pin(iface->outer);
    e = iface->ed;
    if (!e || e->dead) return E_CO_RELEASED;
    LONG idx = -1, cp = 0;
    if (iob == -2 /* REO_IOB_USE_CP */) {
        size_t k = ole_lower_bound(e, in_reo.cp);
        if (k < e->ole_pos.size() && e->ole_pos[k] == in_reo.cp) { idx = (LONG)k; cp = in_reo.cp; }
    } else if (iob == -1 /* REO_IOB_SELECTION */) {
        int lo = sel_lo(e), hi = std::min(sel_hi(e), len(e));
        size_t k = ole_lower_bound(e, lo);
        if (k < e->ole_pos.size() && e->ole_pos[k] < hi) { idx = (LONG)k; cp = e->ole_pos[k]; }
    } else if (iob >= 0 && (size_t)iob < e->ole_objs.size()) {
        idx = iob;
        cp = (size_t)idx < e->ole_pos.size() ? e->ole_pos[(size_t)idx] : 0;
    }
    if (idx < 0 || (size_t)idx >= e->ole_objs.size()) return E_INVALIDARG;
    re_ole_entry *en = e->ole_objs[(size_t)idx];
    re_ole_item it = en ? en->item : re_ole_item{};
    re_ole_entry_addref(en);
    tt::UnwindUndo en_undo(en, re_ole_entry_release_now);
    tt_tom::REOBJECT_ out = in_reo;
    out.cp = cp;
    out.clsid = it.clsid;
    out.poleobj = (flags & 1 /* REO_GETOBJ_POLEOBJ */) ? it.poleobj : nullptr;
    out.pstg = (flags & 2 /* REO_GETOBJ_PSTG */) ? it.pstg : nullptr;
    out.polesite = (flags & 4 /* REO_GETOBJ_POLESITE */) ? it.polesite : nullptr;
    out.sizel.cx = it.cx;
    out.sizel.cy = it.cy;
    out.dvaspect = it.dvaspect;
    out.dwFlags = it.flags;
    out.dwUser = it.user;
    auto safe_rel = [](void *q) { if (q && tt_probe_com_iface(q, 3, true)) { tt::AppCall app; ((tt::IUnknown *)q)->Release(); } };
    tt::UnwindUndo r1((void *)nullptr, safe_rel);
    tt::UnwindUndo r2((void *)nullptr, safe_rel);
    tt::UnwindUndo r3((void *)nullptr, safe_rel);
    bool g1 = false, g2 = false, g3 = false;
    if (out.poleobj && tt_probe_com_iface(out.poleobj, 3, true)) { { tt::AppCall app; ((tt::IUnknown *)out.poleobj)->AddRef(); } r1.held(out.poleobj); g1 = true; }
    if (out.pstg && tt_probe_com_iface(out.pstg, 3, true)) { { tt::AppCall app; ((tt::IUnknown *)out.pstg)->AddRef(); } r2.held(out.pstg); g2 = true; }
    if (out.polesite && tt_probe_com_iface(out.polesite, 3, true)) { { tt::AppCall app; ((tt::IUnknown *)out.polesite)->AddRef(); } r3.held(out.polesite); g3 = true; }
    bool ok = tt_poke_copy(p, &out, sizeof(out));
    if (ok) {
        r3.end(); r2.end(); r1.end();
    } else {
        r3.end(); if (g3) safe_rel(out.polesite);
        r2.end(); if (g2) safe_rel(out.pstg);
        r1.end(); if (g1) safe_rel(out.poleobj);
    }
    en_undo.end();
    re_ole_entry_release_now(en);
    return ok ? S_OK : E_INVALIDARG;
}
HRESULT WINAPI ole_InsertObject(re_IRichEditOle *iface, void *p)
{
    tt_tom::REOBJECT_ reo = {};
    if (!p || !tt_mem_readable(p, sizeof(tt_tom::REOBJECT_)) || !tt_probe_peek_copy(&reo, p, sizeof(reo))) return E_INVALIDARG;
    if (reo.cbStruct != sizeof(tt_tom::REOBJECT_)) return E_INVALIDARG;
    re *e = iface->ed;
    if (!e || e->dead) return E_CO_RELEASED;
    ReOuterPin outer_pin(iface->outer);
    e = iface->ed;
    if (!e || e->dead) return E_CO_RELEASED;
    bool at_sel = (reo.cp == -1 /* REO_CP_SELECTION */);
    if (!at_sel && (reo.cp < 0 || reo.cp > len(e))) return E_INVALIDARG;
    if (e->ole_cb) {
        auto *cb = static_cast<tt_tom::IRichEditOleCallback_ *>(e->ole_cb);
        if (!tt_probe_com_slots(cb, { 6 })) return E_INVALIDARG;
        { tt::AppCall app; cb->AddRef(); }
        HRESULT qhr;
        {
            tt::UnwindUndo cb_undo(cb, re_ole_unwind_release);
            GUID clsid_copy = reo.clsid;
            { tt::AppCall app; qhr = cb->QueryInsertObject(&clsid_copy, reo.pstg, -1 /* REO_CP_SELECTION */); }
        }
        if (tt_probe_com_iface(cb, 3, true)) { tt::AppCall app; cb->Release(); }
        if (qhr != S_OK) return qhr;
        e = iface->ed;
        if (!e || e->dead) return E_CO_RELEASED;
    }
    /* Acquire guest refs on a local before mutating editor state so re-entrant AddRef cannot UAF ole_objs */
    re_ole_item item;
    item.clsid = reo.clsid;
    item.poleobj = (tt::IUnknown *)reo.poleobj;
    item.pstg = (tt::IUnknown *)reo.pstg;
    item.polesite = (tt::IUnknown *)reo.polesite;
    item.cx = reo.sizel.cx; item.cy = reo.sizel.cy;
    item.dvaspect = reo.dvaspect; item.flags = reo.dwFlags; item.user = reo.dwUser;
    if ((item.poleobj && !tt_probe_com_iface(item.poleobj, 3, true)) ||
        (item.pstg && !tt_probe_com_iface(item.pstg, 3, true)) ||
        (item.polesite && !tt_probe_com_iface(item.polesite, 3, true)))
        return E_INVALIDARG;
    {
        tt::UnwindUndo obj_undo(nullptr, re_ole_unwind_release);
        tt::UnwindUndo stg_undo(nullptr, re_ole_unwind_release);
        tt::UnwindUndo site_undo(nullptr, re_ole_unwind_release);
        if (item.poleobj) {
            { tt::AppCall app; item.poleobj->AddRef(); }
            obj_undo.held(item.poleobj);
        }
        if (item.pstg && tt_probe_com_iface(item.pstg, 3, true)) {
            { tt::AppCall app; item.pstg->AddRef(); }
            stg_undo.held(item.pstg);
        }
        if (item.polesite && tt_probe_com_iface(item.polesite, 3, true)) {
            { tt::AppCall app; item.polesite->AddRef(); }
            site_undo.held(item.polesite);
        }
        e = iface->ed;
        if (!e || e->dead) {
            site_undo.end(); stg_undo.end(); obj_undo.end();
            re_ole_release_item(item);
            return E_CO_RELEASED;
        }
        if (item.cx == 0 && item.cy == 0 && item.poleobj && tt_probe_com_iface(item.poleobj, 3, true)) {
            tt_tom::IOleObject_ *oo = nullptr;
            HRESULT qhr = re_qi_guest(item.poleobj, tt_tom::IID_IOleObject_, &oo);
            if (qhr >= 0 && oo) {
                {
                    tt::UnwindUndo oo_undo(oo, re_ole_unwind_release);
                    if (tt_probe_com_slots(oo, { 18 }, false)) {
                        auto *gsz = (SIZE *)tt_heap_alloc(sizeof(SIZE), true);
                        if (gsz) {
                            tt::UnwindUndo sz_undo(gsz, tt_heap_free);
                            HRESULT ghr;
                            { tt::AppCall app; ghr = oo->GetExtent(item.dvaspect ? item.dvaspect : 1u, gsz); }
                            if (ghr >= 0) {
                                item.cx = gsz->cx;
                                item.cy = gsz->cy;
                            }
                            sz_undo.end();
                            tt_heap_free(gsz);
                        }
                    }
                    oo_undo.end();
                }
                if (tt_probe_com_slots(oo, { 2 }, false)) {
                    tt::AppCall app;
                    oo->Release();
                }
            }
        }
        e = iface->ed;
        if (!e || e->dead) {
            site_undo.end(); stg_undo.end(); obj_undo.end();
            re_ole_release_item(item);
            return E_CO_RELEASED;
        }
    }
    tt::CtlRef<re> pin = tom_pin(e);
    int n = len(e);
    int lo, hi;
    if (at_sel) {
        lo = std::min(sel_lo(e), n);
        hi = std::min(sel_hi(e), n);
    } else {
        if (reo.cp < 0 || reo.cp > n) { re_ole_release_item(item); return E_INVALIDARG; }
        lo = hi = reo.cp;
    }
    auto *entry = new (std::nothrow) re_ole_entry{ 1, item };
    if (!entry) { re_ole_release_item(item); return E_OUTOFMEMORY; }
    size_t obj_idx = ole_lower_bound(e, lo);
    DeadOleGuard dead;
    push_undo_range(e, lo, hi, 1, false, &dead.vec());
    CF cf = lo < n ? e->d.cfs[e->d.cf[(size_t)lo]] : e->ins_cf;
    replace_range(e, lo, hi, plain_doc(std::u16string(1, (char16_t)0xFFFC), cf, pf_at(e, lo), e->d), &dead.vec());
    if (obj_idx < e->ole_objs.size()) {
        re_ole_entry_drop(e->ole_objs[obj_idx], dead.vec());
        e->ole_objs[obj_idx] = entry;
    } else {
        re_ole_entry_drop(entry, dead.vec());
    }
    if (at_sel) set_selection(e, lo + 1, lo + 1);
    e->modified = true;
    doc_changed(e);
    dead.flush();
    return S_OK;
}
HRESULT WINAPI TT_NOSP ole_ConvertObject(re_IRichEditOle *iface, LONG iob, const GUID *clsidNew, const char *)
{
    if (!clsidNew || !tt_mem_readable(clsidNew, sizeof(GUID))) return E_INVALIDARG;
    re *e = iface ? iface->ed : nullptr;
    if (!e) return E_CO_RELEASED;
    LONG idx = -1;
    if (iob == -1 /* REO_IOB_SELECTION */) {
        int lo = sel_lo(e), hi = std::min(sel_hi(e), len(e));
        size_t k = ole_lower_bound(e, lo);
        if (k < e->ole_pos.size() && e->ole_pos[k] < hi) idx = (LONG)k;
    } else if (iob >= 0 && (size_t)iob < e->ole_objs.size()) {
        idx = iob;
    }
    if (idx < 0 || (size_t)idx >= e->ole_objs.size() || !e->ole_objs[(size_t)idx]) return E_INVALIDARG;
    GUID ng{};
    if (!tt_probe_peek_copy(&ng, clsidNew, sizeof(GUID))) return E_INVALIDARG;
    e->ole_objs[(size_t)idx]->item.clsid = ng;
    e->modified = true;
    return S_OK;
}
HRESULT WINAPI TT_NOSP ole_ActivateAs(re_IRichEditOle *iface, const GUID *clsidOld, const GUID *clsidNew)
{
    GUID og{}, ng{};
    if (!clsidOld || !clsidNew || !tt_mem_readable(clsidOld, sizeof(GUID)) || !tt_mem_readable(clsidNew, sizeof(GUID)) ||
        !tt_probe_peek_copy(&og, clsidOld, sizeof(GUID)) || !tt_probe_peek_copy(&ng, clsidNew, sizeof(GUID)))
        return E_INVALIDARG;
    re *e = iface ? iface->ed : nullptr;
    if (!e) return E_CO_RELEASED;
    for (re_ole_entry *en : e->ole_objs) {
        if (en && en->item.clsid == og) {
            en->item.clsid = ng;
            e->modified = true;
        }
    }
    return S_OK;
}
HRESULT WINAPI ole_SetHostNames(re_IRichEditOle *, const char *, const char *) { return S_OK; }
HRESULT WINAPI ole_SetLinkAvailable(re_IRichEditOle *, LONG, BOOL) { return E_INVALIDARG; }
HRESULT WINAPI ole_SetDvaspect(re_IRichEditOle *, LONG, DWORD) { return E_INVALIDARG; }
HRESULT WINAPI ole_HandsOffStorage(re_IRichEditOle *, LONG) { return E_INVALIDARG; }
HRESULT WINAPI ole_SaveCompleted(re_IRichEditOle *, LONG, void *) { return E_INVALIDARG; }
HRESULT WINAPI ole_InPlaceDeactivate(re_IRichEditOle *) { return S_OK; }
HRESULT WINAPI ole_ContextSensitiveHelp(re_IRichEditOle *, BOOL) { return S_OK; }
struct ReEnumFormatEtc final : tt::Com<ReEnumFormatEtc, tt_tom::IEnumFORMATETC_> {
    std::vector<tt_tom::FORMATETC_> fmts;
    size_t pos = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_tom::IID_IEnumFORMATETC_ }); }
    HRESULT WINAPI TT_NOSP Next(ULONG celt, tt_tom::FORMATETC_ *rgelt, ULONG *fetched) override
    {
        if (celt > 1 && !fetched) return E_INVALIDARG;
        if (fetched) {
            ULONG z = 0;
            if (!re_poke(fetched, z)) return E_INVALIDARG;
        }
        if (celt) {
            size_t bytes = 0;
            if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(tt_tom::FORMATETC_), &bytes) || !tt_mem_writable(rgelt, bytes))
                return E_INVALIDARG;
        }
        ULONG n = 0;
        while (n < celt && pos < fmts.size()) {
            if (!re_poke(rgelt + n, fmts[pos])) return E_INVALIDARG;
            n++; pos++;
        }
        if (fetched) (void)re_poke(fetched, n);
        return n == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        if (celt > fmts.size() - pos) { pos = fmts.size(); return S_FALSE; }
        pos += celt;
        return S_OK;
    }
    HRESULT WINAPI Reset() override { pos = 0; return S_OK; }
    HRESULT WINAPI Clone(tt_tom::IEnumFORMATETC_ **out) override
    {
        tt_tom::IEnumFORMATETC_ *z = nullptr;
        if (!re_poke(out, z)) return E_INVALIDARG;
        auto *c = new (std::nothrow) ReEnumFormatEtc();
        if (!c) return E_OUTOFMEMORY;
        c->fmts = fmts; c->pos = pos;
        tt_tom::IEnumFORMATETC_ *iface = c;
        if (!re_poke(out, iface)) { c->Release(); return E_INVALIDARG; }
        return S_OK;
    }
};

struct ReDataObject final : tt::Com<ReDataObject, tt_tom::IDataObject_> {
    std::u16string utext;
    std::string atext, rtf;
    UINT cf_rtf = 0;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &tt_tom::IID_IDataObject_ }); }
    HRESULT check_fmt(const tt_tom::FORMATETC_ *f) const
    {
        tt_tom::FORMATETC_ fl{};
        if (!re_peek(f, &fl)) return E_INVALIDARG;
        if (fl.dwAspect != 1 /* DVASPECT_CONTENT */) return (HRESULT)0x8004006B /* DV_E_DVASPECT */;
        if (fl.lindex != -1) return (HRESULT)0x80040068 /* DV_E_LINDEX */;
        if (!(fl.tymed & 1 /* TYMED_HGLOBAL */)) return (HRESULT)0x80040069 /* DV_E_TYMED */;
        if (fl.cfFormat == 13 /* CF_UNICODETEXT */ || fl.cfFormat == 1 /* CF_TEXT */ || (cf_rtf && fl.cfFormat == (WORD)cf_rtf))
            return S_OK;
        return (HRESULT)0x80040064 /* DV_E_FORMATETC */;
    }
    HRESULT WINAPI GetData(tt_tom::FORMATETC_ *f, tt_tom::STGMEDIUM_ *m) override
    {
        tt_tom::FORMATETC_ fl{};
        tt_tom::STGMEDIUM_ zm{};
        if (!f || !m || !tt_mem_readable(f, sizeof(*f)) || !tt_mem_writable(m, sizeof(*m)) ||
            !tt_probe_peek_copy(&fl, f, sizeof(fl)) || !tt_probe_poke_copy(m, &zm, sizeof(zm)))
            return E_INVALIDARG;
        HRESULT hr = check_fmt(&fl);
        if (hr < 0) return hr;
        const void *src = nullptr;
        size_t sz = 0;
        if (fl.cfFormat == 13) {
            src = utext.c_str();
            if (!tt::checked_mul(utext.size() + 1, (size_t)2, &sz)) return E_OUTOFMEMORY;
        } else if (fl.cfFormat == 1) {
            src = atext.c_str();
            sz = atext.size() + 1;
        } else {
            src = rtf.c_str();
            sz = rtf.size() + 1;
        }
        HANDLE g = tt_GlobalAlloc(2 /* GMEM_MOVEABLE */, sz);
        if (!g) return E_OUTOFMEMORY;
        void *p = tt_GlobalLock(g);
        if (!p) { tt_GlobalFree(g); return E_OUTOFMEMORY; }
        memcpy(p, src, sz);
        tt_GlobalUnlock(g);
        tt_tom::STGMEDIUM_ out_m{};
        out_m.tymed = 1 /* TYMED_HGLOBAL */;
        out_m.h = g;
        out_m.pUnkForRelease = nullptr;
        if (!tt_probe_poke_copy(m, &out_m, sizeof(out_m))) { tt_GlobalFree(g); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetDataHere(tt_tom::FORMATETC_ *f, tt_tom::STGMEDIUM_ *m) override
    {
        tt_tom::FORMATETC_ fl{};
        tt_tom::STGMEDIUM_ ml{};
        if (!f || !m || !tt_mem_readable(f, sizeof(*f)) || !tt_mem_writable(m, sizeof(*m)) ||
            !tt_probe_peek_copy(&fl, f, sizeof(fl)) || !tt_probe_peek_copy(&ml, m, sizeof(ml)))
            return E_INVALIDARG;
        if (ml.tymed != 1 /* TYMED_HGLOBAL */) return (HRESULT)0x80040069 /* DV_E_TYMED */;
        if (!ml.h) return E_INVALIDARG;
        HRESULT hr = check_fmt(&fl);
        if (hr < 0) return hr;
        const void *src = nullptr;
        size_t sz = 0;
        if (fl.cfFormat == 13) {
            src = utext.c_str();
            if (!tt::checked_mul(utext.size() + 1, (size_t)2, &sz)) return E_OUTOFMEMORY;
        } else if (fl.cfFormat == 1) {
            src = atext.c_str();
            sz = atext.size() + 1;
        } else {
            src = rtf.c_str();
            sz = rtf.size() + 1;
        }
        SIZE_T dst_sz = tt_GlobalSize(ml.h);
        if (dst_sz < sz) {
            UI("kernel32", GlobalReAlloc, HANDLE (WINAPI *)(HANDLE, SIZE_T, UINT));
            HANDLE nh = GlobalReAlloc_ ? GlobalReAlloc_(ml.h, sz, 2 /* GMEM_MOVEABLE */) : nullptr;
            if (!nh) return (HRESULT)0x80030070 /* STG_E_MEDIUMFULL */;
            ml.h = nh;
            if (!tt_probe_poke_copy(m, &ml, sizeof(ml))) return E_INVALIDARG;
            dst_sz = tt_GlobalSize(ml.h);
        }
        void *p = tt_GlobalLock(ml.h);
        if (!p || dst_sz < sz) {
            if (p) tt_GlobalUnlock(ml.h);
            return (HRESULT)0x80030070;
        }
        memcpy(p, src, sz);
        tt_GlobalUnlock(ml.h);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP QueryGetData(tt_tom::FORMATETC_ *f) override { return check_fmt(f); }
    HRESULT WINAPI TT_NOSP GetCanonicalFormatEtc(tt_tom::FORMATETC_ *in, tt_tom::FORMATETC_ *out) override
    {
        tt_tom::FORMATETC_ fl{};
        if (!re_peek(in, &fl)) return E_INVALIDARG;
        fl.ptd = nullptr;
        if (!re_poke(out, fl)) return E_INVALIDARG;
        return (HRESULT)0x00040130 /* DATA_S_SAMEFORMATETC */;
    }
    HRESULT WINAPI SetData(tt_tom::FORMATETC_ *, tt_tom::STGMEDIUM_ *, BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI EnumFormatEtc(DWORD dir, tt_tom::IEnumFORMATETC_ **out) override
    {
        tt_tom::IEnumFORMATETC_ *z = nullptr;
        if (!re_poke(out, z)) return E_INVALIDARG;
        if (dir != 1 /* DATADIR_GET */) return E_NOTIMPL;
        auto *en = new (std::nothrow) ReEnumFormatEtc();
        if (!en) return E_OUTOFMEMORY;
        en->fmts.push_back({ 13, nullptr, 1, -1, 1 });
        en->fmts.push_back({ 1, nullptr, 1, -1, 1 });
        if (cf_rtf) en->fmts.push_back({ (WORD)cf_rtf, nullptr, 1, -1, 1 });
        tt_tom::IEnumFORMATETC_ *iface = en;
        if (!re_poke(out, iface)) { en->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI DAdvise(tt_tom::FORMATETC_ *, DWORD, void *, DWORD *) override { return (HRESULT)0x80040003 /* OLE_E_ADVISENOTSUPPORTED */; }
    HRESULT WINAPI DUnadvise(DWORD) override { return (HRESULT)0x80040003; }
    HRESULT WINAPI EnumDAdvise(void **) override { return (HRESULT)0x80040003; }
};

HRESULT WINAPI ole_GetClipboardData(re_IRichEditOle *iface, CHARRANGE_ *chrg, DWORD reco, void **pp)
{
    void *z = nullptr;
    if (!re_poke(pp, z)) return E_INVALIDARG;
    CHARRANGE_ cr_snap{};
    if (chrg && !re_peek(chrg, &cr_snap)) return E_INVALIDARG;
    re *e = iface->ed;
    if (!e || e->dead) return E_CO_RELEASED;
    ReOuterPin outer_pin(iface->outer);
    e = iface->ed;
    if (!e || e->dead) return E_CO_RELEASED;
    int n = len(e);
    int lo, hi;
    if (chrg) {
        lo = cr_snap.cpMin < 0 ? 0 : std::min((int)cr_snap.cpMin, n);
        hi = cr_snap.cpMax < 0 ? n : std::min((int)cr_snap.cpMax, n);
        if (lo > hi) std::swap(lo, hi);
    } else {
        lo = std::min(sel_lo(e), n);
        hi = std::min(sel_hi(e), n);
    }
    if (e->ole_cb) {
        auto *cb = static_cast<tt_tom::IRichEditOleCallback_ *>(e->ole_cb);
        if (!tt_probe_com_slots(cb, { 10 })) return E_INVALIDARG;
        { tt::AppCall app; cb->AddRef(); }
        CHARRANGE_ cr = { lo, hi };
        void *cb_obj = nullptr;
        HRESULT hr;
        {
            tt::UnwindUndo cb_undo(cb, re_ole_unwind_release);
            { tt::AppCall app; hr = cb->GetClipboardData(&cr, reco, &cb_obj); }
        }
        if (tt_probe_com_iface(cb, 3, true)) { tt::AppCall app; cb->Release(); }
        if (hr != E_NOTIMPL) {
            if (hr >= 0 && !tt_poke_copy(pp, &cb_obj, sizeof cb_obj)) {
                if (cb_obj && tt_probe_com_iface(cb_obj, 3, true)) { tt::AppCall app; ((tt::IUnknown *)cb_obj)->Release(); }
                return E_POINTER;
            }
            return hr;
        }
        e = iface->ed;
        if (!e || e->dead) return E_CO_RELEASED;
        n = len(e);
        lo = std::min(lo, n);
        hi = std::min(hi, n);
    }
    auto *obj = new (std::nothrow) ReDataObject();
    if (!obj) return E_OUTOFMEMORY;
    obj->utext = range_text(e, lo, hi, true, true);
    /* Windows replaces embedded OLE object placeholders (U+FFFC) with spaces in clipboard plain text */
    for (char16_t &ch : obj->utext) if (ch == 0xFFFC) ch = u' ';
    obj->atext = cp_encode(0, obj->utext);
    obj->rtf = rtf_write(e->d, lo, hi);
    obj->cf_rtf = rtf_format();
    void *pobj = static_cast<tt_tom::IDataObject_ *>(obj);
    if (!tt_poke_copy(pp, &pobj, sizeof pobj)) { obj->Release(); return E_POINTER; }
    return S_OK;
}
HRESULT WINAPI ole_ImportDataObject(re_IRichEditOle *iface, void *lpdataobj, WORD cf, HANDLE)
{
    if (!iface || !lpdataobj || !tt_probe_com_iface(lpdataobj, 4, true)) return E_INVALIDARG;
    re *e = iface->ed;
    if (!e || e->dead) return E_CO_RELEASED;
    ReOuterPin outer_pin(iface->outer);
    e = iface->ed;
    if (!e || e->dead) return E_CO_RELEASED;
    tt::CtlRef<re> pin = tom_pin(e);
    auto *dobj = static_cast<tt_tom::IDataObject_ *>(lpdataobj);
    UINT cfr = rtf_format();
    if (cf && cf != 13 && cf != 1 && (!cfr || cf != (WORD)cfr))
        return (HRESULT)0x80040064 /* DV_E_FORMATETC */;
    struct StgUndo {
        tt_tom::STGMEDIUM_ stg;
        bool locked;
        static void cleanup(void *x)
        {
            auto *u = static_cast<StgUndo *>(x);
            if (!u) return;
            tt_tom::STGMEDIUM_ stg = u->stg;
            bool locked = u->locked;
            delete u;
            if (locked && stg.h) tt_GlobalUnlock(stg.h);
            if (stg.pUnkForRelease) {
                if (!tt_unwind_ending && tt_probe_com_iface(stg.pUnkForRelease, 3, true)) {
                    tt::AppCall app;
                    stg.pUnkForRelease->Release();
                }
            } else if (stg.tymed == 1 /* TYMED_HGLOBAL */ && stg.h) {
                tt_GlobalFree(stg.h);
            }
        }
    };
    struct ReGetDataStage {
        tt_tom::FORMATETC_ fe;
        tt_tom::STGMEDIUM_ stg;
    };
    WORD try_cf[3] = { cf ? cf : (WORD)cfr, cf ? (WORD)0 : (WORD)13, cf ? (WORD)0 : (WORD)1 };
    for (WORD fmt_id : try_cf) {
        if (!fmt_id) continue;
        auto *gd = (ReGetDataStage *)tt_heap_alloc(sizeof(ReGetDataStage), true);
        if (!gd) return E_OUTOFMEMORY;
        gd->fe = { fmt_id, nullptr, 1 /* DVASPECT_CONTENT */, -1, 1 /* TYMED_HGLOBAL */ };
        HRESULT hr;
        {
            tt::UnwindUndo gd_undo(gd, tt_heap_free);
            tt::AppCall app;
            hr = dobj->GetData(&gd->fe, &gd->stg);
        }
        tt_tom::STGMEDIUM_ got_stg = gd->stg;
        tt_heap_free(gd);
        e = iface->ed;
        if (hr < 0) {
            if (!e || e->dead) return E_CO_RELEASED;
            continue;
        }
        auto *su = new (std::nothrow) StgUndo{ got_stg, false };
        if (!su) {
            StgUndo tmp{ got_stg, false };
            if (tmp.stg.pUnkForRelease && tt_probe_com_iface(tmp.stg.pUnkForRelease, 3, true)) {
                tt::AppCall app; tmp.stg.pUnkForRelease->Release();
            } else if (tmp.stg.tymed == 1 && tmp.stg.h) {
                tt_GlobalFree(tmp.stg.h);
            }
            return E_OUTOFMEMORY;
        }
        tt::UnwindUndo stg_undo(su, StgUndo::cleanup);
        bool dead = !e || e->dead;
        if (su->stg.tymed == 1 /* TYMED_HGLOBAL */ && su->stg.h) {
            if (!dead) {
                SIZE_T bytes = tt_GlobalSize(su->stg.h);
                void *p = tt_GlobalLock(su->stg.h);
                if (p) su->locked = true;
                if (p && bytes > 0) {
                    if (cfr && fmt_id == (WORD)cfr) {
                        size_t slen = strnlen((const char *)p, bytes);
                        load_rtf(e, (const char *)p, slen, true, false);
                    } else if (fmt_id == 13 /* CF_UNICODETEXT */) {
                        size_t wmax = bytes / 2;
                        const char16_t *ws = (const char16_t *)p;
                        size_t wlen = 0;
                        while (wlen < wmax && ws[wlen]) wlen++;
                        insert_text(e, std::u16string(ws, wlen), true, false, false);
                    } else if (fmt_id == 1 /* CF_TEXT */) {
                        size_t slen = strnlen((const char *)p, bytes);
                        insert_text(e, cp_decode(0, (const char *)p, slen), true, false, false);
                    }
                }
            }
            stg_undo.end();
            StgUndo::cleanup(su);
            return dead ? E_CO_RELEASED : S_OK;
        }
        stg_undo.end();
        StgUndo::cleanup(su);
        if (dead) return E_CO_RELEASED;
    }
    return (HRESULT)0x80040064 /* DV_E_FORMATETC */;
}

const re_IRichEditOleVtbl ole_vtbl = {
    ole_qi, ole_addref, ole_release,
    ole_GetClientSite, ole_GetObjectCount, ole_GetLinkCount, ole_GetObject, ole_InsertObject,
    ole_ConvertObject, ole_ActivateAs, ole_SetHostNames, ole_SetLinkAvailable, ole_SetDvaspect,
    ole_HandsOffStorage, ole_SaveCompleted, ole_InPlaceDeactivate, ole_ContextSensitiveHelp,
    ole_GetClipboardData, ole_ImportDataObject
};

/* Windowed RichEdit IRichEditOle + ITextDocument host */
struct re_ole_host {
    re_IUnknown unk;
    re_IRichEditOle ole_iface;
    TomDocAdapter *doc_iface;
    LONG ref;
};
re_ole_host *host_from_unk(re_IUnknown *u) { return (re_ole_host *)((char *)u - offsetof(re_ole_host, unk)); }
ULONG WINAPI host_release(re_IUnknown *iface);
HRESULT WINAPI TT_NOSP host_qi(re_IUnknown *iface, const GUID *iid, void **out)
{
    void *z = nullptr;
    if (!re_poke(out, z)) return E_POINTER;
    GUID g{};
    if (!re_peek(iid, &g)) return E_INVALIDARG;
    re_ole_host *h = host_from_unk(iface);
    void *res = nullptr;
    if (guid_eq(&g, &re_IID_IUnknown)) res = &h->unk;
    else if (guid_eq(&g, &exp_IID_IRichEditOle)) res = &h->ole_iface;
    else if (guid_eq(&g, &tt_tom::IID_ITextDocument) || guid_eq(&g, &tt_tom::IID_ITextDocument2Old) || guid_eq(&g, &tt_tom::IID_IDispatch))
        res = h->doc_iface;
    else return E_NOINTERFACE;
    __atomic_add_fetch(&h->ref, 1, __ATOMIC_RELAXED);
    if (!re_poke(out, res)) { host_release(&h->unk); return E_POINTER; }
    return S_OK;
}
ULONG WINAPI host_addref(re_IUnknown *iface)
{
    return (ULONG)__atomic_add_fetch(&host_from_unk(iface)->ref, 1, __ATOMIC_RELAXED);
}
void host_destroy(re_IUnknown *iface)
{
    re_ole_host *h = host_from_unk(iface);
    delete h->doc_iface;
    delete h;
}
ULONG WINAPI host_release(re_IUnknown *iface)
{
    re_ole_host *h = host_from_unk(iface);
    LONG r = __atomic_sub_fetch(&h->ref, 1, __ATOMIC_ACQ_REL);
    if (r == 0) {
        re_unk_unregister(&h->unk);
        host_destroy(iface);
    }
    return (ULONG)r;
}
const re_IUnknownVtbl host_unk_vtbl = { host_qi, host_addref, host_release };

LRESULT re_get_ole_interface(re *e, void **out)
{
    void *z = nullptr;
    if (!re_poke(out, z)) return 0;
    if (!e) return 0;
    if (!e->ole_host) {
        auto *h = new (std::nothrow) re_ole_host();
        if (!h) return 0;
        h->unk.lpVtbl = &host_unk_vtbl;
        h->ole_iface.lpVtbl = &ole_vtbl;
        h->ole_iface.ed = e;
        h->ole_iface.outer = &h->unk;
        h->doc_iface = new (std::nothrow) TomDocAdapter(e, &h->unk);
        if (!h->doc_iface) { delete h; return 0; }
        h->ref = 1; /* control holds 1 reference; caller gets +1 below -> ref == 2 */
        if (!re_unk_register(&h->unk, &host_unk_vtbl, &h->ref, host_destroy)) { delete h->doc_iface; delete h; return 0; }
        e->ole_host = h;
    }
    auto *h = (re_ole_host *)e->ole_host;
    h->unk.lpVtbl->AddRef(&h->unk);
    void *res = &h->ole_iface;
    if (!re_poke(out, res)) { h->unk.lpVtbl->Release(&h->unk); return 0; }
    return 1;
}

BOOL re_ole_set_callback(re *e, void *cb)
{
    if (!e || e->dead) return FALSE;
    tt::IUnknown *n = (tt::IUnknown *)cb;
    if (n) {
        if (!tt_probe_com_iface(n, 3, true)) return FALSE;
        { tt::AppCall app; n->AddRef(); }
        if (e->dead) {
            if (tt_probe_com_iface(n, 3, true)) { tt::AppCall app; n->Release(); }
            return FALSE;
        }
    }
    tt::IUnknown *old = e->ole_cb;
    e->ole_cb = n;
    if (old && tt_probe_com_iface(old, 3, true)) { tt::AppCall app; old->Release(); }
    return TRUE;
}

void re_ole_cleanup(re *e)
{
    if (!e) return;
    e->dead = true;
    tom_close_doc_file(e);
    auto children = std::move(e->tom_children);
    e->tom_children.clear();
    for (void *p : children) ((TomChild *)p)->detach();
    auto *sel = (TomRange *)e->tom_sel;
    e->tom_sel = nullptr;
    auto *h = (re_ole_host *)e->ole_host;
    e->ole_host = nullptr;
    if (h) {
        h->ole_iface.ed = nullptr;
        if (h->doc_iface) h->doc_iface->ed = nullptr;
    }
    tt::IUnknown *cb = e->ole_cb;
    e->ole_cb = nullptr;
    tt::IUnknown *mf = e->msg_filter;
    e->msg_filter = nullptr;
    auto rel_unk = [](void *p) { if (p && tt_probe_com_iface(p, 3, true)) { tt::AppCall app; ((tt::IUnknown *)p)->Release(); } };
    auto rel_host = [](void *p) { if (p) { auto *x = (re_ole_host *)p; x->unk.lpVtbl->Release(&x->unk); } };
    tt::UnwindUndo h_undo(h, rel_host);
    tt::UnwindUndo mf_undo(mf, rel_unk);
    tt::UnwindUndo cb_undo(cb, rel_unk);
    DeadOleGuard dead;
    re_ole_detach_vec(e->ole_objs, dead.vec());
    e->ole_pos.clear();
    re_ole_detach_snaps(e->undo, dead.vec());
    re_ole_detach_snaps(e->redo, dead.vec());
    if (sel) sel->Release();
    dead.flush();
    cb_undo.end();
    rel_unk(cb);
    mf_undo.end();
    rel_unk(mf);
    h_undo.end();
    rel_host(h);
}

LRESULT re_selection_type(re *e)
{
    int lo = sel_lo(e), hi = std::min(sel_hi(e), len(e) + 1);
    if (lo == hi) return 0; /* SEL_EMPTY */
    int ntext = 0, nobj = 0, end = std::min(hi, len(e));
    for (int i = lo; i < end; i++) {
        if (e->d.text[(size_t)i] == 0xFFFC) nobj++;
        else ntext++;
    }
    if (hi > len(e)) ntext++; /* implicit final CR */
    LRESULT st = 0;
    if (ntext > 0) st |= 1; /* SEL_TEXT */
    if (ntext > 1) st |= 4; /* SEL_MULTICHAR */
    if (nobj > 0) st |= 2;  /* SEL_OBJECT */
    if (nobj > 1) st |= 8;  /* SEL_MULTIOBJECT */
    return st;
}

} // namespace

/* exports: windowless ITextServices, window procedures, and IIDs */
static WINAPI LONG tt_CreateTextServices(void *outer, void *host, void **out)
{
    void *null_p = nullptr;
    if (!re_poke(out, null_p)) return (LONG)0x80070057; /* E_INVALIDARG */
    if (!host) return (LONG)0x80004003; /* E_POINTER */
    void *hvt = nullptr;
    if (!tt_peek_ptr(host, &hvt) || !hvt || !tt_mem_readable(hvt, sizeof(re_IUnknownVtbl))) return (LONG)0x80070057; /* E_INVALIDARG */
    if (outer) {
        void *ovt = nullptr;
        if (!tt_peek_ptr(outer, &ovt) || !ovt || !tt_mem_readable(ovt, sizeof(re_IUnknownVtbl))) return (LONG)0x80070057;
    }
    re_ITextHost *th = (re_ITextHost *)host;
    constexpr size_t ts_probe = sizeof(text_services) + 2u * ((sizeof(undo_rec) > 512u ? sizeof(undo_rec) : 512u) + 16u * sizeof(void *));
    text_services *s = tt::try_alloc_probe(ts_probe) ? new (std::nothrow) text_services() : nullptr;
    if (!s) return (LONG)0x8007000E; /* E_OUTOFMEMORY */
    s->inner_unk.lpVtbl = &ts_inner_vtbl;
    s->ts_iface.lpVtbl = &ts_vtbl;
    s->outer_unk = outer ? (re_IUnknown *)outer : &s->inner_unk;
    s->ole_iface.lpVtbl = &ole_vtbl;
    s->ole_iface.ed = &s->editor;
    s->ole_iface.outer = s->outer_unk;
    s->doc_iface = new (std::nothrow) TomDocAdapter(&s->editor, s->outer_unk);
    if (!s->doc_iface) { delete s; return (LONG)0x8007000E; }
    s->host = th;
    s->ref = 1;
    if (!re_unk_register(&s->inner_unk, &ts_inner_vtbl, &s->ref, ts_inner_destroy)) { tom_doc_destroy(s->doc_iface); delete s; return (LONG)0x8007000E; }
    tt::UnwindUndo ts_undo(s, [](void *p) { ts_inner_release(&static_cast<text_services *>(p)->inner_unk); });
    s->in_place_active = false;
    s->ui_active = false;
    s->editor.hwnd = nullptr;
    s->editor.windowless = true;
    s->editor.version = 2;
    s->editor.def_cf = CF();
    s->editor.def_cf.face = intern(u"System");
    s->editor.def_cf.height = 200;
    if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxGetCharFormat)) {
        const void *hcf = nullptr;
        HRESULT hr;
        { tt::AppCall app; hr = fn(s->host, &hcf); }
        uint32_t cb = 0;
        if (hr == 0 && hcf && tt_peek_u32(hcf, &cb) && cf_size_ok(cb) && tt_mem_readable(hcf, cb)) {
            alignas(8) uint8_t cf_snap[sizeof(CHARFORMAT2W_)] = {};
            if (tt_probe_peek_copy(cf_snap, hcf, cb)) {
                ((CHARFORMAT_HEAD *)cf_snap)->cbSize = cb;
                cf_apply(s->editor.def_cf, cf_snap);
            }
        }
    }
    s->editor.d = doc();
    s->editor.d.set_default_cf(s->editor.def_cf);
    s->editor.ins_cf = s->editor.def_cf;
    s->editor.def_pf = PF();
    s->editor.wl_props = 0x1 | 0x2 | 0x400; /* TXTBIT_RICHTEXT | TXTBIT_MULTILINE | TXTBIT_WORDWRAP */
    s->editor.user_rect = { 0, 0, 400, 200 };
    s->editor.use_user_rect = true;
    if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxGetPropertyBits)) {
        DWORD bits = 0;
        HRESULT hr;
        { tt::AppCall app; hr = fn(s->host, 0xFFFFFFFFu, &bits); }
        if (hr == 0) s->editor.wl_props = bits;
    }
    if (auto fn = ts_host_slot(s->host, &re_ITextHostVtbl::TxGetScrollBars)) {
        DWORD sb = 0;
        HRESULT hr;
        { tt::AppCall app; hr = fn(s->host, &sb); }
        if (hr == 0) {
            s->editor.want_vscroll = (sb & (WS_VSCROLL | ES_AUTOVSCROLL)) != 0;
            s->editor.want_hscroll = (sb & (WS_HSCROLL | ES_AUTOHSCROLL)) != 0;
        }
    }
    ts_sync_host_rect(s, nullptr);
    void *unk_out = &s->inner_unk;
    if (!re_poke(out, unk_out)) {
        ts_undo.end();
        ts_inner_release(&s->inner_unk);
        return (LONG)0x80004003; /* E_POINTER */
    }
    ts_undo.end();
    return 0; /* S_OK */
}
static WINAPI BOOL tt_REExtendedRegisterClass(void) { tt_richedit_attach("riched20"); return TRUE; }
static WINAPI LRESULT tt_RichEditANSIWndProc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return re20_proc(h, m, wp, lp); }
static WINAPI LRESULT tt_RichEdit10ANSIWndProc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return re10_proc(h, m, wp, lp); }
static WINAPI LRESULT tt_RichEditWndProc(HWND h, UINT m, WPARAM wp, LPARAM lp) { return re50_proc(h, m, wp, lp); }
static WINAPI LONG tt_DllGetVersion(DWORD *info)
{
    DWORD cb = 0;
    if (!info || !tt_mem_writable(info, 20) || !tt_probe_peek_copy(&cb, info, sizeof(cb)) || cb < 20) return (LONG)0x80070057;
    DWORD out[4] = { 5, 31, 0, 2 };   /* 5.31, DLLVER_PLATFORM_NT */
    return tt_probe_poke_copy(info + 1, out, sizeof(out)) ? 0 : (LONG)0x80070057;
}

/* ---- msftedit Win10/11 exports (17) ---- */
static const GUID exp_IID_ITextServices2 =
    { 0x8D33F741u, 0xCF58u, 0x11CEu, { 0xA8, 0x9D, 0x00, 0xAA, 0x00, 0x6C, 0xAD, 0xC5 } };
static const GUID exp_IID_ITextDocument2 =
    { 0xC241F5E0u, 0x7206u, 0x11D8u, { 0xA2, 0xC7, 0x00, 0xA0, 0xD1, 0xD6, 0xC6, 0xB3 } };
static const GUID exp_IID_IRicheditUiaOverrides =
    { 0xF2FB5CC0u, 0xB5A9u, 0x437Fu, { 0x9B, 0xA2, 0x47, 0x63, 0x20, 0x82, 0x26, 0x9F } };
static const GUID exp_IID_IRicheditUiaNotificationOverrides =
    { 0xA2A89F34u, 0x41D8u, 0x4F90u, { 0xAB, 0xCE, 0x26, 0x1A, 0x55, 0x5C, 0x54, 0x1A } };
static const GUID exp_IID_IRicheditWindowlessAccessibility =
    { 0x983E572Du, 0x20CDu, 0x460Bu, { 0x91, 0x04, 0x83, 0x11, 0x15, 0x92, 0xDD, 0x10 } };

static bool g_re_disable_oleinit_check = false;
static void *g_re_custom_textout = nullptr;
static DWORD g_re_dpi_override = 0;

static WINAPI LONG tt_ShutdownTextServices(void *pTextServices)
{
    if (!pTextServices || !tt_probe_com_slots(pTextServices, { 2 }, false)) return (LONG)0x80070057;
    void *vt = nullptr;
    void *fn = nullptr;
    if (!tt_probe_peek_copy(&vt, pTextServices, sizeof(void *)) || !vt ||
        !tt_probe_peek_copy(&fn, (const uint8_t *)vt + 2 * sizeof(void *), sizeof(void *)) || !fn)
        return (LONG)0x80070057;
    using rel_t = ULONG (WINAPI *)(void *);
    { tt::AppCall app; ((rel_t)fn)(pTextServices); }
    return 0;
}

static WINAPI TT_NOSP LONG tt_msftedit_DllGetActivationFactory(void *activatableClassId, void **factory)
{
    (void)activatableClassId;
    void *null_p = nullptr;
    if (!re_poke(factory, null_p)) return (LONG)0x80004003;
    return (LONG)0x80040111; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI void tt_DisableOleinitCheck(void) { __atomic_store_n(&g_re_disable_oleinit_check, true, __ATOMIC_RELAXED); }
static WINAPI LONG tt_SetCustomTextOutHandlerEx(void *handler, DWORD flags)
{ (void)flags; __atomic_store_n(&g_re_custom_textout, handler, __ATOMIC_RELAXED); return 0; }
static WINAPI LONG tt_SetTextServicesDpiCalculationOverride(DWORD mode)
{ __atomic_store_n(&g_re_dpi_override, mode, __ATOMIC_RELAXED); return 0; }

/* Unicode Mathematical Alphanumeric Symbols mapping (U+1D400..U+1D7FF) */
static WINAPI DWORD tt_GetMathAlphanumeric(DWORD ch, DWORD style)
{
    if (ch >= 'A' && ch <= 'Z') {
        DWORD base = (style == 1) ? 0x1D400u : (style == 2 ? 0x1D434u : (style == 3 ? 0x1D468u : 0u));
        if (base) return base + (ch - 'A');
    } else if (ch >= 'a' && ch <= 'z') {
        DWORD base = (style == 1) ? 0x1D41Au : (style == 2 ? 0x1D44Eu : (style == 3 ? 0x1D482u : 0u));
        if (base) return base + (ch - 'a');
    } else if (ch >= '0' && ch <= '9' && style == 1) {
        return 0x1D7CEu + (ch - '0');
    }
    return ch;
}
static WINAPI TT_NOSP DWORD tt_GetMathAlphanumericCode(DWORD ch_trail, WCHAR *pch)
{
    WCHAR out = 0;
    DWORD code = 0;
    DWORD cp = (ch_trail >= 0xDC00u && ch_trail <= 0xDFFFu) ? (0x1D400u + (ch_trail - 0xDC00u)) : ch_trail;
    if (cp >= 0x1D400u && cp < 0x1D41Au) { out = (WCHAR)('A' + (cp - 0x1D400u)); code = 1; }
    else if (cp >= 0x1D41Au && cp < 0x1D434u) { out = (WCHAR)('a' + (cp - 0x1D41Au)); code = 1; }
    else if (cp >= 0x1D434u && cp < 0x1D44Eu) { out = (WCHAR)('A' + (cp - 0x1D434u)); code = 2; }
    else if (cp >= 0x1D44Eu && cp < 0x1D468u) { out = (WCHAR)('a' + (cp - 0x1D44Eu)); code = 2; }
    else if (cp >= 0x1D468u && cp < 0x1D482u) { out = (WCHAR)('A' + (cp - 0x1D468u)); code = 3; }
    else if (cp >= 0x1D482u && cp < 0x1D49Cu) { out = (WCHAR)('a' + (cp - 0x1D482u)); code = 3; }
    else if (cp >= 0x1D7CEu && cp <= 0x1D7D7u) { out = (WCHAR)('0' + (cp - 0x1D7CEu)); code = 1; }
    if (pch) (void)re_poke(pch, out);
    return code;
}
static WINAPI LONG tt_MathBuildUp(void *range, void *strs, LONG flags)
{ (void)strs; (void)flags; return range ? 0 : (LONG)0x80070057; }
static WINAPI LONG tt_MathBuildDown(void *range, void *strs, LONG flags)
{ (void)strs; (void)flags; return range ? 0 : (LONG)0x80070057; }
static WINAPI LONG tt_MathTranslate(void *range, DWORD flags) { (void)flags; return range ? 0 : (LONG)0x80070057; }

TT_EXPORTS("riched20", riched20,
    TT_X(CreateTextServices), TT_X(REExtendedRegisterClass), TT_X(RichEditANSIWndProc), TT_X(RichEdit10ANSIWndProc)
#ifdef __x86_64__
    , { "IID_IRichEditOle", (void *)&exp_IID_IRichEditOle },
    { "IID_IRichEditOleCallback", (void *)&exp_IID_IRichEditOleCallback },
    { "IID_ITextServices", (void *)&exp_IID_ITextServices },
    { "IID_ITextHost", (void *)&exp_IID_ITextHost },
    { "IID_ITextHost2", (void *)&exp_IID_ITextHost2 }
#endif
)
TT_EXPORTS("msftedit", msftedit,
    TT_X(CreateTextServices), TT_X(REExtendedRegisterClass), TT_X(RichEditANSIWndProc), TT_X(RichEditWndProc),
    TT_X(RichEdit10ANSIWndProc), TT_X(DllGetVersion),
    { "DllGetActivationFactory", (void *)tt_msftedit_DllGetActivationFactory },
    TT_X(ShutdownTextServices),
    TT_X(SetCustomTextOutHandlerEx), TT_X(SetTextServicesDpiCalculationOverride),
    TT_X(GetMathAlphanumeric), TT_X(GetMathAlphanumericCode),
    TT_X(MathBuildUp), TT_X(MathBuildDown), TT_X(MathTranslate)
#ifdef __x86_64__
    , { "IID_IRichEditOle", (void *)&exp_IID_IRichEditOle },
    { "IID_IRichEditOleCallback", (void *)&exp_IID_IRichEditOleCallback },
    { "IID_ITextServices", (void *)&exp_IID_ITextServices },
    { "IID_ITextServices2", (void *)&exp_IID_ITextServices2 },
    { "IID_ITextDocument2", (void *)&exp_IID_ITextDocument2 },
    { "IID_ITextHost", (void *)&exp_IID_ITextHost },
    { "IID_ITextHost2", (void *)&exp_IID_ITextHost2 },
    { "IID_IRicheditUiaOverrides", (void *)&exp_IID_IRicheditUiaOverrides },
    { "IID_IRicheditUiaNotificationOverrides", (void *)&exp_IID_IRicheditUiaNotificationOverrides },
    { "IID_IRicheditWindowlessAccessibility", (void *)&exp_IID_IRicheditWindowlessAccessibility }
#endif
)
#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static tt_export riched20_iid_exp[5];
static tt_export_table riched20_iid_tab = { "riched20", riched20_iid_exp, 5, NULL };
static tt_export msftedit_iid_exp[10];
static tt_export_table msftedit_iid_tab = { "msftedit", msftedit_iid_exp, 10, NULL };
__attribute__((constructor)) static void richedit_iid_data_init(void)
{
    auto *g = static_cast<GUID *>(tt_low_data_alloc(10 * sizeof(GUID), alignof(GUID)));
    if (!g) return;
    g[0] = exp_IID_IRichEditOle;
    g[1] = exp_IID_IRichEditOleCallback;
    g[2] = exp_IID_ITextServices;
    g[3] = exp_IID_ITextHost;
    g[4] = exp_IID_ITextHost2;
    g[5] = exp_IID_ITextServices2;
    g[6] = exp_IID_ITextDocument2;
    g[7] = exp_IID_IRicheditUiaOverrides;
    g[8] = exp_IID_IRicheditUiaNotificationOverrides;
    g[9] = exp_IID_IRicheditWindowlessAccessibility;
    riched20_iid_exp[0] = { "IID_IRichEditOle",         (void *)&g[0] };
    riched20_iid_exp[1] = { "IID_IRichEditOleCallback", (void *)&g[1] };
    riched20_iid_exp[2] = { "IID_ITextServices",        (void *)&g[2] };
    riched20_iid_exp[3] = { "IID_ITextHost",            (void *)&g[3] };
    riched20_iid_exp[4] = { "IID_ITextHost2",           (void *)&g[4] };
    tt_register_exports(&riched20_iid_tab);
    msftedit_iid_exp[0] = { "IID_IRichEditOle",                      (void *)&g[0] };
    msftedit_iid_exp[1] = { "IID_IRichEditOleCallback",              (void *)&g[1] };
    msftedit_iid_exp[2] = { "IID_ITextServices",                     (void *)&g[2] };
    msftedit_iid_exp[3] = { "IID_ITextServices2",                    (void *)&g[5] };
    msftedit_iid_exp[4] = { "IID_ITextDocument2",                    (void *)&g[6] };
    msftedit_iid_exp[5] = { "IID_ITextHost",                         (void *)&g[3] };
    msftedit_iid_exp[6] = { "IID_ITextHost2",                        (void *)&g[4] };
    msftedit_iid_exp[7] = { "IID_IRicheditUiaOverrides",             (void *)&g[7] };
    msftedit_iid_exp[8] = { "IID_IRicheditUiaNotificationOverrides", (void *)&g[8] };
    msftedit_iid_exp[9] = { "IID_IRicheditWindowlessAccessibility",  (void *)&g[9] };
    tt_register_exports(&msftedit_iid_tab);
}
#endif
#if TT_64
TT_EXPORTS("msftedit", msftedit_oleinit, TT_X(DisableOleinitCheck))
#else   /* Win11 x86 exports it stdcall-decorated (#8) */
TT_EXPORTS("msftedit", msftedit_oleinit, { "_DisableOleinitCheck@0", (void *)tt_DisableOleinitCheck })
#endif
TT_EXPORTS("riched32", riched32,
    TT_X(DllGetVersion))
