/*
 * RichEdit: the RTF reader and writer and the code page helpers (see src/richedit.h).
 *
 * Reader: groups and the usual destinations (\fonttbl with \fcharset/\cpg, \colortbl, fields with
 * HYPERLINK targets, \pn/\pntext/\listtext numbering, \*-destinations and the known non-text
 * destinations skipped, \bin data skipped), character formats (\plain \b \i \ul* \strike \v
 * \caps \scaps \outl \shad \embo \impr \sub \super \up \dn \f \fs \cf \cb \highlight \lang
 * \protect), paragraph formats (\pard \ql \qr \qc \qj \li \ri \fi \sb \sa \sl \slmult \tx \rtlpar),
 * \uN with \ucN, \'hh decoded with the current font's code page (double-byte code pages too),
 * the named special characters, \line (U+000B, a soft line break), \tab, and table rows as
 * tab-separated paragraphs.
 * Writer: \rtf1\ansi\ansicpg1252 with a font and colour table, \pard paragraph formats, the
 * character format changes, HYPERLINK fields for links, \'hh for code page 1252 and \uN? for
 * the rest.
 */
#include "richedit.h"
#include "fingerprint.h"
#include "util/keep_errno.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include <errno.h>
#include <iconv.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <deque>
#include <string_view>
#include <unordered_map>

namespace tt_re {

static inline bool ascii_isalpha(unsigned char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'); }
static inline bool ascii_isdigit(unsigned char c) { return c >= '0' && c <= '9'; }
static inline bool ascii_isalnum(unsigned char c) { return ascii_isalpha(c) || ascii_isdigit(c); }
static inline bool ascii_isxdigit(unsigned char c) { return ascii_isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }

/* ------------------------------------------------------------------ interned strings */

static pthread_mutex_t intern_lock = PTHREAD_MUTEX_INITIALIZER;
static std::vector<std::u16string *> *intern_tab;
static std::unordered_map<std::u16string_view, uint32_t> *intern_idx;

uint32_t intern(const std::u16string &s)
{
    if (s.empty()) return 0;
    {
        tt::ScopedLock l(intern_lock);
        if (intern_idx) {
            auto it = intern_idx->find(std::u16string_view(s));
            if (it != intern_idx->end()) return it->second;
        }
    }
    std::u16string *copy = new (std::nothrow) std::u16string();
    if (!copy || !tt::try_str_reserve(*copy, s.size())) {
        delete copy;
        return 0;
    }
    copy->assign(s);
    uint32_t ret = 0;
    {
        tt::ScopedLock l(intern_lock);
        if (!intern_tab) {
            auto *tab = new (std::nothrow) std::vector<std::u16string *>();
            auto *idx = new (std::nothrow) std::unordered_map<std::u16string_view, uint32_t>();
            auto *empty_s = new (std::nothrow) std::u16string();
            if (!tab || !idx || !empty_s || !tt::try_vec_grow(*tab, 1u)) {
                delete empty_s;
                delete tab;
                delete idx;
                tab = nullptr;
            } else {
                tab->push_back(empty_s);
                intern_tab = tab;
                intern_idx = idx;
            }
        }
        if (intern_tab && intern_idx) {
            auto it = intern_idx->find(std::u16string_view(*copy));
            if (it != intern_idx->end()) {
                ret = it->second;
            } else if (intern_tab->size() < (size_t)UINT32_MAX &&
                       tt::try_vec_grow(*intern_tab, intern_tab->size() + 1u) &&
                       tt::try_hash_insert_probe(*intern_idx)) {
                uint32_t id = (uint32_t)intern_tab->size();
                intern_tab->push_back(copy);
                intern_idx->emplace(std::u16string_view(*copy), id);
                copy = nullptr;
                ret = id;
            }
        }
    }
    delete copy;
    return ret;
}
std::u16string interned(uint32_t i)
{
    std::u16string out;
    tt::ScopedLock l(intern_lock);
    if (intern_tab && i < intern_tab->size() && (*intern_tab)[i]) {
        const std::u16string &src = *(*intern_tab)[i];
        if (tt::try_str_reserve(out, src.size())) out.assign(src);
    }
    return out;
}

/* ------------------------------------------------------------------ code pages */

static const uint16_t cp1252_high[32] = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
};
/* the Symbol font's private characters that matter in documents (bullets, arrows, signs) */
static char16_t symbol_char(unsigned char c)
{
    switch (c) {
    case 0xB7: return 0x2022; case 0xA8: return 0x2663; case 0xA9: return 0x2666; case 0xAA: return 0x2665; case 0xAB: return 0x2194;
    case 0xAC: return 0x2190; case 0xAD: return 0x2191; case 0xAE: return 0x2192; case 0xAF: return 0x2193; case 0xB0: return 0x00B0;
    case 0xB1: return 0x00B1; case 0xB4: return 0x00D7; case 0xB8: return 0x00F7; case 0xD3: return 0x00A9; case 0xD2: return 0x00AE;
    case 0xD4: return 0x2122; case 0xE0: return 0x25CA; case 0xBC: return 0x2026; case 0x2D: return 0x2212;
    }
    return c;
}
/* Wingdings bullets used by list templates */
static char16_t wingdings_char(unsigned char c)
{
    switch (c) {
    case 0xA7: return 0x25AA; case 0x6E: return 0x25A0; case 0x71: return 0x2751; case 0x76: return 0x2756; case 0xD8: return 0x27A2;
    case 0xFC: return 0x2714; case 0xFB: return 0x2716; case 0x9F: return 0x2022; case 0xA1: return 0x25CB; case 0x6C: return 0x25CF;
    case 0xE0: return 0x2192; case 0xE8: return 0x2794;
    }
    return c;
}

static void iconv_decode_with(iconv_t cd, const char *s, size_t n, std::u16string &out)
{
    out.clear();
    iconv(cd, nullptr, nullptr, nullptr, nullptr);
    char *in = (char *)s;
    size_t il = n;
    char chunk[1024];
    while (il) {
        char *o = chunk;
        size_t ol = sizeof(chunk);
        size_t r = iconv(cd, &in, &il, &o, &ol);
        int ic_err = (r == (size_t)-1) ? errno : 0;
        size_t produced = (size_t)(o - chunk) / 2;
        if (produced) {
            size_t want = 0;
            if (!tt::checked_add(out.size(), produced, &want) || !tt::try_str_reserve(out, want)) {
                out.clear();
                return;
            }
            out.append((const char16_t *)chunk, produced);
        }
        if (r == (size_t)-1) {
            if (ic_err == E2BIG && produced) continue;
            size_t want = 0;
            if (!tt::checked_add(out.size(), (size_t)1u, &want) || !tt::try_str_reserve(out, want)) {
                out.clear();
                return;
            }
            out.push_back(u'?');   /* an invalid byte becomes '?' */
            in++; il--;
        }
    }
}
static std::u16string iconv_decode(const char *name, const char *s, size_t n)
{
    tt::KeepErrno keep_errno;
    std::u16string out;
    iconv_t cd = iconv_open("UTF-16LE", name);
    if (cd == (iconv_t)-1) return out;
    iconv_decode_with(cd, s, n, out);
    iconv_close(cd);
    return out;
}
static const char *iconv_name(unsigned cp, char *buf, size_t n)
{
    switch (cp) {
    case 10000: return "MACINTOSH";
    case 20932: return "EUC-JP";
    case 936: return "GBK";
    case 949: return "UHC";
    case 950: return "BIG5";
    case 1361: return "JOHAB";
    case 20866: return "KOI8-R";
    case 21866: return "KOI8-U";
    case 28592: return "ISO-8859-2";
    case 28595: return "ISO-8859-5";
    case 28597: return "ISO-8859-7";
    }
    snprintf(buf, n, "CP%u", cp);
    return buf;
}

/* dedicated internal sentinel for RTF Wingdings so Win32 CP_MACCP (2) does not collide */
static constexpr unsigned CP_WINGDINGS_INTERNAL = 0xFFFF0002u;

std::u16string cp_decode(unsigned cp, const char *s, size_t n)
{
    std::u16string out;
    if (!n) return out;
    if (cp == 1200) {
        size_t units = n / 2;
        if (units && tt::try_str_reset_resize(out, units)) memcpy(&out[0], s, units * 2);
        return out;
    }
    if (cp == 42) {
        if (!tt::try_str_reserve(out, n)) return out;
        for (size_t i = 0; i < n; i++) out.push_back(symbol_char((unsigned char)s[i]));
        return out;
    }
    if (cp == CP_WINGDINGS_INTERNAL) {
        if (!tt::try_str_reserve(out, n)) return out;
        for (size_t i = 0; i < n; i++) out.push_back(wingdings_char((unsigned char)s[i]));
        return out;
    }
    if (cp <= 3) cp = tt_cp_resolve(cp);   /* CP_ACP / CP_OEMCP / CP_MACCP / CP_THREAD_ACP */
    if (cp == 65001) {   /* text that is not UTF-8 is read as 1252 */
        if (tt_utf8_to_u16_strict(s, n, out)) return out;
        cp = 1252;
    }
    if (cp == 1252 || cp == 28591 || cp == 20127) {
        if (!tt::try_str_reserve(out, n)) return out;
        for (size_t i = 0; i < n; i++) {
            unsigned char c = (unsigned char)s[i];
            out.push_back(cp == 1252 && c >= 0x80 && c < 0xA0 ? (char16_t)cp1252_high[c - 0x80] : (char16_t)c);
        }
        return out;
    }
    char nb[16];
    out = iconv_decode(iconv_name(cp, nb, sizeof nb), s, n);
    if (out.empty()) return cp_decode(1252, s, n);
    return out;
}

/* one UTF-16 unit as a 1252 byte, or -1 */
static int to_1252(char16_t c)
{
    if (c < 0x80 || (c >= 0xA0 && c <= 0xFF)) return c;
    for (int i = 0; i < 32; i++) if (cp1252_high[i] == c && c > 0xFF) return 0x80 + i;
    return -1;
}

std::string cp_encode(unsigned cp, const std::u16string &s)
{
    std::string out;
    if (s.empty()) return out;
    if (cp == 1200) {
        size_t bytes = 0;
        if (tt::checked_mul(s.size(), (size_t)2u, &bytes) && tt::try_str_reset_resize(out, bytes))
            memcpy(&out[0], s.data(), bytes);
        return out;
    }
    if (cp <= 3) cp = tt_cp_resolve(cp);
    if (cp == 65001) {
        tt_u16_to_utf8(s, out);
        return out;
    }
    if (cp == 1252 || cp == 28591 || cp == 20127) {
        if (!tt::try_str_reserve(out, s.size())) return out;
        for (char16_t c : s) { int b = cp == 1252 ? to_1252(c) : (c < (cp == 20127 ? 0x80 : 0x100) ? c : -1); out.push_back(b < 0 ? '?' : (char)b); }
        return out;
    }
    tt::KeepErrno keep_errno;
    char nb[16];
    iconv_t cd = iconv_open(iconv_name(cp, nb, sizeof nb), "UTF-16LE");
    if (cd == (iconv_t)-1) return cp_encode(1252, s);
    char chunk[1024];
    char *in = (char *)s.data();
    size_t il = s.size() * 2;
    while (il >= 2) {
        char *o = chunk;
        size_t ol = sizeof(chunk);
        size_t r = iconv(cd, &in, &il, &o, &ol);
        int ic_err = (r == (size_t)-1) ? errno : 0;
        size_t produced = (size_t)(o - chunk);
        if (produced) {
            size_t want = 0;
            if (!tt::checked_add(out.size(), produced, &want) || !tt::try_str_reserve(out, want)) {
                out.clear();
                break;
            }
            out.append(chunk, produced);
        }
        if (r == (size_t)-1) {
            if (ic_err == E2BIG && produced) continue;
            size_t want = 0;
            if (!tt::checked_add(out.size(), (size_t)1u, &want) || !tt::try_str_reserve(out, want)) {
                out.clear();
                break;
            }
            out.push_back('?');
            in += 2; il -= 2;
        }
    }
    iconv_close(cd);
    return out;
}

bool is_rtf(const char *s, size_t n)
{
    return (n >= 5 && !memcmp(s, "{\\rtf", 5)) || (n >= 6 && !memcmp(s, "{\\urtf", 6));
}

/* ------------------------------------------------------------------ reader */

namespace {

unsigned charset_cp(int cs, unsigned ansicpg)
{
    switch (cs) {
    case 0: return 1252;
    case 1: return ansicpg;
    case 2: return 42;           /* SYMBOL_CHARSET */
    case 77: return 10000;
    case 128: return 932;
    case 129: return 949;
    case 130: return 1361;
    case 134: return 936;
    case 136: return 950;
    case 161: return 1253;
    case 162: return 1254;
    case 163: return 1258;
    case 177: return 1255;
    case 178: return 1256;
    case 186: return 1257;
    case 204: return 1251;
    case 222: return 874;
    case 238: return 1250;
    case 254: return 437;
    case 255: return 850;
    }
    return ansicpg;
}

enum dest_t { D_TEXT, D_SKIP, D_FONTTBL, D_COLORTBL, D_FLDINST, D_PN, D_PNTXT, D_LABEL };

struct font_entry { int num; std::u16string face; int charset = 1; unsigned cpg = 0; bool wingdings = false; };
struct color_entry { COLORREF c = 0; bool set = false; };
struct field { std::u16string inst; size_t depth; };

struct state {
    CF cf;
    PF pf;
    int uc = 1;
    dest_t dest = D_TEXT;
    int font = -1;               /* the \f number in effect, -1 for \deff */
    bool link = false;
    bool intbl = false;
};

struct reader {
    const char *p, *end;
    const CF base;
    const PF base_pf;
    doc *d;
    std::vector<state> stack;
    state st;
    std::vector<font_entry> fonts;
    std::vector<color_entry> colors;
    color_entry cur_color;
    std::vector<field> fields;
    unsigned ansicpg = 1252;
    int deff = -1;
    int skip = 0;                /* characters still to skip after \u */
    std::string pending;         /* 8-bit bytes not decoded yet */
    unsigned pending_cp = 1252;
    std::u16string fontname;     /* \fonttbl: the face being read */
    font_entry *cur_font = nullptr;
    size_t font_depth = 0;
    bool fonttbl_need_close = false;
    bool is_urtf = false;
    DWORD parse_err = 0;
    std::u16string label;        /* \pntext/\listtext of the paragraph being read */
    std::u16string pntxt_before, pntxt_after;
    PF pn;                       /* \pn properties being read */
    size_t pn_depth = 0, label_depth = 0;
    bool have_pn = false;
    iconv_t icd = (iconv_t)-1;
    unsigned icd_cp = 0;
    bool icd_bad = false;
    std::u16string pending_u16;
    uint16_t cached_cfi = 0;
    bool cf_dirty = true;

    reader(const char *s, size_t n, const CF &b, const PF &bp, doc *out) : p(s), end(s + n), base(b), base_pf(bp), d(out) { st.cf = base; st.pf = base_pf; }
    ~reader()
    {
        if (icd != (iconv_t)-1) {
            tt::KeepErrno keep_errno;
            iconv_close(icd);
        }
    }

    font_entry *find_font(int num) { for (auto &f : fonts) if (f.num == num) return &f; return nullptr; }
    unsigned cur_cp()
    {
        if (st.dest == D_FONTTBL && cur_font) {
            if (cur_font->cpg) return cur_font->cpg;
            return cur_font->charset == 2 ? ansicpg : charset_cp(cur_font->charset, ansicpg);
        }
        font_entry *f = find_font(st.font >= 0 ? st.font : deff);
        if (!f) return ansicpg;
        if (f->wingdings) return CP_WINGDINGS_INTERNAL;
        if (f->cpg) return f->cpg;
        return charset_cp(f->charset, ansicpg);
    }
    CF effective_cf()
    {
        CF c = st.cf;
        if (st.font < 0 && deff >= 0) {
            if (font_entry *f = find_font(deff)) { c.face = intern(f->face); c.charset = (uint8_t)f->charset; }
        }
        return c;
    }
    uint16_t current_cfi()
    {
        if (cf_dirty) {
            cached_cfi = d->cf_index(effective_cf());
            cf_dirty = false;
        }
        return cached_cfi;
    }
    void decode_pending(unsigned cp, const char *s, size_t n, std::u16string &out)
    {
        out.clear();
        if (!n) return;
        if (cp <= 3) cp = tt_cp_resolve(cp);
        if (cp == 1200 || cp == 42 || cp == CP_WINGDINGS_INTERNAL || cp == 65001 ||
            cp == 1252 || cp == 28591 || cp == 20127) {
            out = cp_decode(cp, s, n);
            return;
        }
        tt::KeepErrno keep_errno;
        if (cp != icd_cp) {
            if (icd != (iconv_t)-1) { iconv_close(icd); icd = (iconv_t)-1; }
            icd_cp = cp;
            char nb[16];
            icd = iconv_open("UTF-16LE", iconv_name(cp, nb, sizeof nb));
            icd_bad = (icd == (iconv_t)-1);
        }
        if (!icd_bad) iconv_decode_with(icd, s, n, out);
        if (out.empty()) out = cp_decode(1252, s, n);
    }
    void put(char16_t ch)
    {
        switch (st.dest) {
        case D_TEXT: {
            if (ch == 0) return;
            d->push(ch, current_cfi(), 0);
            return;
        }
        case D_FONTTBL: fontname.push_back(ch); return;
        case D_FLDINST: if (!fields.empty()) fields.back().inst.push_back(ch); return;
        case D_LABEL: label.push_back(ch); return;
        case D_PNTXT: (pntxt_after_mode ? pntxt_after : pntxt_before).push_back(ch); return;
        default: return;
        }
    }
    void flush()
    {
        if (pending.empty()) return;
        decode_pending(pending_cp, pending.data(), pending.size(), pending_u16);
        pending.clear();
        for (char16_t c : pending_u16) put(c);
    }
    void byte(unsigned char b)
    {
        if (st.dest == D_SKIP) return;
        if (st.dest == D_FONTTBL && b == ';') { flush(); end_font(); return; }
        unsigned cp = cur_cp();
        if (!pending.empty() && cp != pending_cp) flush();
        pending_cp = cp;
        pending.push_back((char)b);
    }
    void text(char16_t c) { flush(); put(c); }
    void end_font()
    {
        if (cur_font) {
            while (!fontname.empty() && (fontname.back() == u' ')) fontname.pop_back();
            size_t s = 0; while (s < fontname.size() && fontname[s] == u' ') s++;
            cur_font->face = fontname.substr(s);
            static const char16_t wd[] = u"Wingdings";
            cur_font->wingdings = cur_font->face.compare(0, 9, wd) == 0;
            cf_dirty = true;
        }
        fontname.clear();
        cur_font = nullptr;
        font_depth = 0;
    }
    void par(char16_t mark = u'\r')
    {
        flush();
        if (st.dest != D_TEXT && st.dest != D_FONTTBL && st.dest != D_COLORTBL) return;
        PF f = st.pf;
        if (have_pn) { /* keep \pn numbering */ }
        else if (!label.empty() && !f.numbering) f.label = intern(label);
        label.clear();
        have_pn = false;
        d->push(mark, current_cfi(), d->pf_index(f));
    }
    /* Absurd nesting: past max_depth levels the contents are ignored, and the levels below are only
     * counted (a few MB of '{' must not cost ~220 bytes of saved state each) */
    static constexpr size_t max_depth = 4096;
    size_t too_deep = 0;         /* open groups beyond max_depth */
    void group_open()
    {
        flush();
        if (too_deep || stack.size() >= max_depth) {
            if (!too_deep) { stack.push_back(st); st.dest = D_SKIP; }
            too_deep++;
            return;
        }
        stack.push_back(st);
    }
    void group_close()
    {
        flush();
        if (too_deep > 1) { too_deep--; return; }
        if (too_deep) too_deep = 0;   /* the first group past the limit: its saved state comes back below */
        if (stack.empty()) return;
        dest_t was = st.dest;
        size_t depth = stack.size();
        if (was == D_FONTTBL && cur_font) {
            bool sub_unterm = (depth == font_depth && stack.back().dest == D_FONTTBL);
            if (depth == font_depth || stack.back().dest != D_FONTTBL) end_font();
            if (sub_unterm) fonttbl_need_close = true;
        }
        if (was == D_COLORTBL && (cur_color.set)) { colors.push_back(cur_color); cur_color = {}; }
        st = stack.back();
        stack.pop_back();
        cf_dirty = true;
        if (pn_depth && depth == pn_depth) {   /* \pn ends: its numbering belongs to the enclosing paragraph */
            pn_depth = 0;
            st.pf.numbering = pn.numbering; st.pf.numstyle = pn.numstyle; st.pf.numstart = pn.numstart; st.pf.numtab = pn.numtab;
            if (pn.numbering == PFN_BULLET && !pntxt_before.empty()) st.pf.label = intern(pntxt_before.substr(0, 1));
            else if (pn.numbering > PFN_BULLET) {
                bool open = !pntxt_before.empty() && pntxt_before[0] == u'(';
                bool close = !pntxt_after.empty() && pntxt_after[0] == u')';
                bool period = !pntxt_after.empty() && pntxt_after[0] == u'.';
                st.pf.numstyle = (uint16_t)(open && close ? PFNS_PARENS : close ? PFNS_PAREN : period ? PFNS_PERIOD : PFNS_PLAIN);
            }
            have_pn = pn.numbering != 0;
        }
        if (label_depth && depth == label_depth) label_depth = 0;
        while (!fields.empty() && fields.back().depth > stack.size()) fields.pop_back();
    }
    void set_dest(dest_t dd) { flush(); st.dest = dd; }

    void control(const char *w, bool has_arg, int arg)
    {
#define IS(s) (!strcmp(w, s))
        int a = has_arg ? arg : 1;
        if (IS("bin")) {   /* \binN: N bytes of binary data, never RTF, in any destination; one character for \uc */
            if (has_arg && arg > 0) p += std::min<ptrdiff_t>(arg, end - p);
            if (skip > 0) skip--;
            return;
        }
        if (skip > 0) { skip--; return; }
        if (st.dest == D_SKIP) return;

        /* destinations */
        if (IS("fonttbl")) { set_dest(D_FONTTBL); return; }
        if (IS("colortbl")) { set_dest(D_COLORTBL); return; }
        if (IS("stylesheet") || IS("info") || IS("pict") || IS("header") || IS("footer") || IS("headerl") || IS("headerr") || IS("headerf") ||
            IS("footerl") || IS("footerr") || IS("footerf") || IS("footnote") || IS("listtable") || IS("listoverridetable") || IS("rsidtbl") ||
            IS("xmlnstbl") || IS("themedata") || IS("colorschememapping") || IS("latentstyles") || IS("datastore") || IS("generator") ||
            IS("object") || IS("nonshppict") || IS("mmathPr") || IS("pgdsctbl") || IS("revtbl") || IS("filetbl") || IS("bkmkstart") ||
            IS("bkmkend") || IS("annotation") || IS("atnid") || IS("atnauthor") || IS("comment") || IS("userprops") || IS("docvar") ||
            IS("template") || IS("password") || IS("passwordhash") || IS("wgrffmtfilter") || IS("blipuid") || IS("sp") || IS("shpinst") ||
            IS("fldtype") || IS("formfield") || IS("datafield") || IS("objdata") || IS("objclass") || IS("objname") || IS("panose") ||
            IS("falt") || IS("fname") || IS("listpicture") || IS("ud")) {
            set_dest(D_SKIP); return;
        }
        if (IS("upr")) return;          /* {\upr{ansi}{\*\ud{unicode}}}: the ansi part is read, \ud skipped */
        if (IS("result") || IS("shppict") || IS("shp") || IS("shptxt")) return;
        if (IS("field")) { flush(); fields.push_back({ u"", stack.size() }); return; }
        if (IS("fldinst")) { set_dest(fields.empty() ? D_SKIP : D_FLDINST); return; }
        if (IS("fldrslt")) {
            flush();
            st.dest = D_TEXT;
            if (!fields.empty()) {
                std::u16string url = hyperlink_target(fields.back().inst);
                if (!url.empty()) { st.cf.effects |= CFE_LINK; st.cf.url = intern(url); cf_dirty = true; }
            }
            return;
        }
        if (IS("pntext") || IS("listtext")) { set_dest(have_pn ? D_SKIP : D_LABEL); label.clear(); label_depth = stack.size(); return; }
        if (IS("pn")) {
            flush();
            pn = PF(); pn.numbering = 0; pntxt_before.clear(); pntxt_after.clear();
            st.dest = D_PN; pn_depth = stack.size();
            return;
        }
        if (st.dest == D_PN || st.dest == D_PNTXT) {
            if (IS("pnlvlblt")) pn.numbering = PFN_BULLET;
            else if (IS("pnlvlbody") || IS("pnlvlcont")) { if (!pn.numbering) pn.numbering = PFN_ARABIC; }
            else if (IS("pndec")) pn.numbering = PFN_ARABIC;
            else if (IS("pnlcltr")) pn.numbering = PFN_LCLETTER;
            else if (IS("pnucltr")) pn.numbering = PFN_UCLETTER;
            else if (IS("pnlcrm")) pn.numbering = PFN_LCROMAN;
            else if (IS("pnucrm")) pn.numbering = PFN_UCROMAN;
            else if (IS("pnstart")) pn.numstart = (uint16_t)a;
            else if (IS("pnindent")) pn.numtab = (uint16_t)a;
            else if (IS("pnf")) { flush(); if (find_font(arg)) { st.font = arg; cf_dirty = true; } }   /* the font of \pntxtb/\pntxta (Symbol bullets) */
            else if (IS("pntxtb")) { flush(); pntxt_before.clear(); pntxt_after_mode = false; st.dest = D_PNTXT; }
            else if (IS("pntxta")) { flush(); pntxt_after.clear(); pntxt_after_mode = true; st.dest = D_PNTXT; }
            if (st.dest == D_PNTXT) control_text(w, has_arg, arg);
            return;
        }
        if (st.dest == D_FONTTBL) {
            if (IS("f")) { flush(); if (cur_font) end_font(); fonts.push_back({}); fonts.back().num = arg; cur_font = &fonts.back(); font_depth = stack.size(); fontname.clear(); cf_dirty = true; }
            else if (IS("fcharset") && cur_font) { cur_font->charset = arg; cf_dirty = true; }
            else if (IS("cpg") && cur_font) cur_font->cpg = (unsigned)arg;
            else if (IS("u")) { flush(); d->push((char16_t)(arg < 0 ? arg + 65536 : arg), current_cfi(), 0); skip = st.uc; }
            else if (IS("par") || IS("sect") || IS("page")) { par(); }
            else control_text(w, has_arg, arg);
            return;
        }
        if (st.dest == D_COLORTBL) {
            if (IS("red")) { cur_color.c = (cur_color.c & 0xFFFF00) | (DWORD)(arg & 0xFF); cur_color.set = true; }
            else if (IS("green")) { cur_color.c = (cur_color.c & 0xFF00FF) | ((DWORD)(arg & 0xFF) << 8); cur_color.set = true; }
            else if (IS("blue")) { cur_color.c = (cur_color.c & 0x00FFFF) | ((DWORD)(arg & 0xFF) << 16); cur_color.set = true; }
            else if (IS("par") || IS("sect") || IS("page")) { par(); }
            return;
        }

        /* document */
        if (IS("ansi")) { ansicpg = 1252; return; }
        if (IS("mac")) { ansicpg = 10000; return; }
        if (IS("pc")) { ansicpg = 437; return; }
        if (IS("pca")) { ansicpg = 850; return; }
        if (IS("ansicpg")) { if (arg > 0) ansicpg = (unsigned)arg; return; }
        if (IS("deff")) { deff = arg; cf_dirty = true; return; }
        if (IS("uc")) { st.uc = arg < 0 ? 0 : arg; return; }
        if (IS("u")) {
            flush();
            char16_t uc = (char16_t)(arg < 0 ? arg + 65536 : arg);
            if (st.dest == D_TEXT) d->push(uc, current_cfi(), 0);
            else put(uc);
            skip = st.uc;
            return;
        }

        /* character formats */
        CF &c = st.cf;
        auto eff = [&](DWORD bit, bool on) { if (on) c.effects |= bit; else c.effects &= ~bit; cf_dirty = true; };
        if (IS("plain")) {
            flush();
            uint16_t url = c.url; bool lk = (c.effects & CFE_LINK) != 0;
            CF n = base; n.face = c.face; n.charset = c.charset; n.height = 240;
            n.effects = (n.effects & ~(DWORD)(CFE_BOLD | CFE_ITALIC | CFE_UNDERLINE | CFE_STRIKEOUT | CFE_HIDDEN | CFE_SUBSCRIPT | CFE_SUPERSCRIPT |
                                          CFE_SMALLCAPS | CFE_ALLCAPS | CFE_OUTLINE | CFE_SHADOW | CFE_EMBOSS | CFE_IMPRINT | CFE_PROTECTED)) | CFE_AUTOCOLOR | CFE_AUTOBACKCOLOR;
            n.weight = 400; n.offset = 0; n.ultype = 1;
            if (lk) { n.effects |= CFE_LINK; n.url = url; }
            c = n;
            cf_dirty = true;
            return;
        }
        if (IS("b")) { flush(); eff(CFE_BOLD, a != 0); c.weight = a ? 700 : 400; return; }
        if (IS("i")) { flush(); eff(CFE_ITALIC, a != 0); return; }
        if (IS("ul")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 1; return; }
        if (IS("ulnone")) { flush(); eff(CFE_UNDERLINE, false); return; }
        if (IS("ulw")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 2; return; }
        if (IS("uldb")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 3; return; }
        if (IS("uld")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 4; return; }
        if (IS("uldash")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 5; return; }
        if (IS("uldashd")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 6; return; }
        if (IS("uldashdd")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 7; return; }
        if (IS("ulwave")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 8; return; }
        if (IS("ulth")) { flush(); eff(CFE_UNDERLINE, a != 0); c.ultype = 9; return; }
        if (IS("strike")) { flush(); eff(CFE_STRIKEOUT, a != 0); return; }
        if (IS("striked")) { flush(); eff(CFE_STRIKEOUT, a != 0); return; }
        if (IS("v")) { flush(); eff(CFE_HIDDEN, a != 0); return; }
        if (IS("caps")) { flush(); eff(CFE_ALLCAPS, a != 0); return; }
        if (IS("scaps")) { flush(); eff(CFE_SMALLCAPS, a != 0); return; }
        if (IS("outl")) { flush(); eff(CFE_OUTLINE, a != 0); return; }
        if (IS("shad")) { flush(); eff(CFE_SHADOW, a != 0); return; }
        if (IS("embo")) { flush(); eff(CFE_EMBOSS, a != 0); return; }
        if (IS("impr")) { flush(); eff(CFE_IMPRINT, a != 0); return; }
        if (IS("protect")) { flush(); eff(CFE_PROTECTED, a != 0); return; }
        if (IS("revised")) { flush(); eff(CFE_REVISED, a != 0); return; }
        if (IS("sub")) { flush(); eff(CFE_SUBSCRIPT, true); eff(CFE_SUPERSCRIPT, false); return; }
        if (IS("super")) { flush(); eff(CFE_SUPERSCRIPT, true); eff(CFE_SUBSCRIPT, false); return; }
        if (IS("nosupersub")) { flush(); eff(CFE_SUBSCRIPT | CFE_SUPERSCRIPT, false); return; }
        /* half points to twips, saturated: a parameter goes up to 999999999 (bug: \\fs433333333 overflowed int) */
        auto x10 = [](long long v) { v *= 10; return (int)(v > 0x7fffffff ? 0x7fffffff : v < -0x7fffffff ? -0x7fffffff : v); };
        if (IS("up")) { flush(); c.offset = x10(has_arg ? arg : 6); cf_dirty = true; return; }
        if (IS("dn")) { flush(); c.offset = x10(-(long long)(has_arg ? arg : 6)); cf_dirty = true; return; }
        if (IS("fs")) { flush(); c.height = x10(has_arg ? arg : 24); if (c.height <= 0) c.height = 240; cf_dirty = true; return; }
        if (IS("f")) {
            flush();
            if (font_entry *f = find_font(arg)) { st.font = arg; c.face = intern(f->face); c.charset = (uint8_t)f->charset; cf_dirty = true; }
            return;
        }
        if (IS("cf")) {
            flush();
            if (arg > 0 && arg < (int)colors.size() && colors[(size_t)arg].set) { c.color = colors[(size_t)arg].c; c.effects &= ~(DWORD)CFE_AUTOCOLOR; }
            else c.effects |= CFE_AUTOCOLOR;
            cf_dirty = true;
            return;
        }
        if (IS("cb") || IS("highlight") || IS("chcbpat")) {
            flush();
            if (arg > 0 && arg < (int)colors.size() && colors[(size_t)arg].set) { c.back = colors[(size_t)arg].c; c.effects &= ~(DWORD)CFE_AUTOBACKCOLOR; }
            else c.effects |= CFE_AUTOBACKCOLOR;
            cf_dirty = true;
            return;
        }
        if (IS("lang")) { flush(); if (arg > 0) { c.lcid = (uint32_t)arg; cf_dirty = true; } return; }

        /* paragraph formats */
        PF &f = st.pf;
        if (IS("pard")) {
            flush();
            f = PF();   /* RTF's defaults, not the control's (Windows: \pard in an ES_CENTER control gives PFA_LEFT) */
            st.intbl = false;
            return;
        }
        if (IS("ql")) { f.align = PFA_LEFT; return; }
        if (IS("qr")) { f.align = PFA_RIGHT; return; }
        if (IS("qc")) { f.align = PFA_CENTER; return; }
        if (IS("qj")) { f.align = PFA_JUSTIFY; return; }
        if (IS("li")) { int fi = -f.offset; f.start = arg + fi; return; }
        if (IS("fi")) { int lft = f.start + f.offset; f.start = lft + arg; f.offset = -arg; return; }
        if (IS("ri")) { f.right = arg; return; }
        if (IS("sb")) { f.before = arg; return; }
        if (IS("sa")) { f.after = arg; return; }
        if (IS("sl")) {
            if (!has_arg || arg == 0) { f.rule = 0; f.spacing = 0; }
            else if (arg > 0) { f.rule = 3; f.spacing = arg; }
            else { f.rule = 4; f.spacing = -arg; }
            return;
        }
        if (IS("slmult")) { if (a && f.rule == 3) { f.rule = 5; f.spacing = f.spacing / 12; } return; }
        if (IS("tx") || IS("tb")) { if (f.ntabs < 32) f.tabs[f.ntabs++] = arg; return; }
        if (IS("rtlpar")) { f.effects |= 0x1 /* PFE_RTLPARA */; return; }
        if (IS("ltrpar")) { f.effects &= ~0x1; return; }
        if (IS("intbl")) { st.intbl = true; return; }

        /* text */
        if (IS("par") || IS("sect") || IS("page")) { par(); return; }
        if (IS("line")) { text(0x0B); return; }
        if (IS("cell") || IS("nestcell")) { text(u'\t'); return; }
        if (IS("row") || IS("nestrow")) {
            flush();
            if (st.dest == D_TEXT) {
                if (d->size() && d->text.back() == u'\t') { d->text.pop_back(); d->cf.pop_back(); d->pf.pop_back(); }
                par();
            }
            return;
        }
        control_text(w, has_arg, arg);
#undef IS
    }
    bool pntxt_after_mode = false;
    /* the control words that stand for characters */
    void control_text(const char *w, bool has_arg, int arg)
    {
        (void)has_arg; (void)arg;
        static const struct { const char *w; char16_t c; } chars[] = {
            { "tab", u'\t' }, { "emdash", 0x2014 }, { "endash", 0x2013 }, { "bullet", 0x2022 }, { "lquote", 0x2018 }, { "rquote", 0x2019 },
            { "ldblquote", 0x201C }, { "rdblquote", 0x201D }, { "emspace", u' ' }, { "enspace", u' ' }, { "qmspace", 0x2005 },
            { "zwj", 0x200D }, { "zwnj", 0x200C }, { "ltrmark", 0x200E }, { "rtlmark", 0x200F }, { "zwbo", 0x200B }, { "zwnbo", 0xFEFF },
            { "~", 0x00A0 }, { "_", 0x2011 }, { "-", 0x00AD },
        };
        for (const auto &c : chars) if (!strcmp(w, c.w)) { text(c.c); return; }
    }
    static std::u16string hyperlink_target(const std::u16string &inst)
    {
        size_t i = 0;
        while (i < inst.size() && inst[i] == u' ') i++;
        static const char16_t hl[] = u"HYPERLINK";
        if (inst.compare(i, 9, hl) != 0) return u"";
        i += 9;
        std::u16string url, anchor;
        while (i < inst.size()) {
            while (i < inst.size() && inst[i] == u' ') i++;
            if (i >= inst.size()) break;
            bool sw = inst[i] == u'\\';
            char16_t opt = sw && i + 1 < inst.size() ? inst[i + 1] : 0;
            if (sw) { i += 2; continue; }
            std::u16string arg;
            if (inst[i] == u'"') { i++; while (i < inst.size() && inst[i] != u'"') arg.push_back(inst[i++]); i++; }
            else while (i < inst.size() && inst[i] != u' ') arg.push_back(inst[i++]);
            (void)opt;
            if (url.empty()) url = arg; else if (anchor.empty()) anchor = arg;
        }
        return url;
    }

    void run()
    {
        while (p < end) {
            unsigned char ch = (unsigned char)*p++;
            if (fonttbl_need_close && st.dest == D_FONTTBL) {
                if (ch == '}') {
                    fonttbl_need_close = false;
                } else if (ch == '\r' || ch == '\n') {
                    continue;
                } else if (ch == ';') {
                    fonttbl_need_close = false;
                    continue;
                } else {
                    parse_err = (DWORD)-14;
                    break;
                }
            }
            if (ch == '{') { if (skip > 0) skip = 0; group_open(); continue; }
            if (ch == '}') { if (skip > 0) skip = 0; group_close(); if (stack.empty()) break; continue; }
            if (ch == '\\') {
                if (p >= end) { pending.clear(); break; }
                unsigned char n = (unsigned char)*p;
                if (n == '\'') {   /* \'hh */
                    p++;
                    int v = 0, k = 0;
                    while (k < 2 && p < end && ascii_isxdigit((unsigned char)*p)) { char x = *p++; v = v * 16 + (x <= '9' ? x - '0' : (x | 0x20) - 'a' + 10); k++; }
                    if (skip > 0) { skip--; continue; }
                    if (st.dest == D_PN || st.dest == D_COLORTBL) continue;
                    byte((unsigned char)v);
                    continue;
                }
                if (n >= 0x80) continue;   /* Win11: non-ASCII after '\' is text, not a control symbol */
                if (!ascii_isalpha(n)) {   /* control symbol */
                    p++;
                    if (n == '\\' || n == '{' || n == '}') { if (skip > 0) { skip--; continue; } byte(n); continue; }
                    if (n == '*') {   /* an ignorable destination: skipped unless known */
                        if (p < end && *p == '\\') {
                            const char *q = p + 1; char word[32]; int k = 0;
                            while (q < end && ascii_isalpha((unsigned char)*q) && k < 31) word[k++] = *q++;
                            word[k] = 0;
                            if (strcmp(word, "fldinst") && strcmp(word, "pn") && strcmp(word, "shppict") && strcmp(word, "listtext") && strcmp(word, "pntext") &&
                                strcmp(word, "result"))
                                set_dest(D_SKIP);
                        } else set_dest(D_SKIP);
                        continue;
                    }
                    if (n == '\r' || n == '\n') { control("par", false, 0); continue; }
                    char sym[2] = { (char)n, 0 };
                    control(sym, false, 0);
                    continue;
                }
                char word[33]; int k = 0;
                while (p < end && ascii_isalpha((unsigned char)*p)) { if (k < 32) word[k++] = *p; p++; }
                word[k] = 0;
                bool neg = false, has = false; long v = 0;
                if (p < end && *p == '-' && p + 1 < end && ascii_isdigit((unsigned char)p[1])) { neg = true; p++; }
                while (p < end && ascii_isdigit((unsigned char)*p)) { has = true; if (v < 100000000) v = v * 10 + (*p - '0'); p++; }
                if (p >= end) break;   /* truncated control word at EOF: abort before executing it */
                if (*p == ' ') p++;
                if (neg) v = -v;
                control(word, has, (int)v);
                continue;
            }
            if (ch == '\r' || ch == '\n') continue;
            if (skip > 0) { skip--; continue; }
            if (st.dest == D_COLORTBL) {
                if (ch == ';') { colors.push_back(cur_color); cur_color = {}; }
                continue;
            }
            if (st.dest == D_PN) continue;
            if (ch == 0x0B && st.dest == D_TEXT) { par(); continue; }
            if (ch == 0) { if (st.dest == D_TEXT) byte(' '); continue; }   /* NUL bytes in the stream read as spaces */
            if (ch >= 0x80 && !is_urtf && cur_cp() == 1252) {
                if (st.dest != D_SKIP) text((char16_t)ch);
                continue;
            }
            byte(ch);
        }
        flush();
    }
};

}   // namespace

bool rtf_read(const char *data, size_t n, const CF &base, const PF &base_pf, bool strip_last, doc *out, DWORD *rtf_err, bool allow_bare_brace)
{
    if (rtf_err) *rtf_err = 0;
    size_t start = 0;
    bool ok_hdr = is_rtf(data, n);
    if (!ok_hdr && allow_bare_brace && data && n > 0) {
        size_t i = 0;
        while (i < n && (data[i] == ' ' || data[i] == '\t' || data[i] == '\r' || data[i] == '\n')) i++;
        if (i < n && data[i] == '{') { ok_hdr = true; start = i; }
    }
    if (!ok_hdr) return false;
    reader r(data + start, n - start, base, base_pf, out);
    r.is_urtf = (n - start >= 6 && !memcmp(data + start, "{\\urtf", 6));
    r.run();
    bool unclosed = (!r.stack.empty() || r.too_deep > 0);
    if (rtf_err) *rtf_err = r.parse_err ? r.parse_err : (unclosed ? 0x80070026u : 0u);
    /* the paragraph of the last characters without a \par keeps the base format; a final \par
     * of a whole-document load becomes the document's final paragraph mark (unless truncated/aborted) */
    if (strip_last && !unclosed && !r.parse_err && out->size() &&
        (out->text.back() == u'\r' || (allow_bare_brace && out->text.back() == 0x0B))) {
        out->end_pf = out->pf.back();
        out->end_cf = out->cf.back();
        out->text.pop_back(); out->cf.pop_back(); out->pf.pop_back();
    } else {
        out->end_pf = out->pf_index(base_pf);
        out->end_cf = out->cf_index(base);
    }
    return true;
}

/* ------------------------------------------------------------------ writer */

namespace {
void put_text(std::string &o, char16_t c, bool &need_space)
{
    auto word = [&](const char *w) { o += w; need_space = true; };
    if (need_space && (c == ' ' || (c < 0x80 && ascii_isalnum((unsigned char)c)) || c == '-')) o += ' ';
    need_space = false;
    switch (c) {
    case u'\\': o += "\\\\"; return;
    case u'{': o += "\\{"; return;
    case u'}': o += "\\}"; return;
    case u'\t': word("\\tab"); return;
    case 0x0B: word("\\line"); return;
    case 0x00A0: o += "\\~"; return;
    case 0x2011: o += "\\_"; return;
    }
    if (c >= 0x20 && c < 0x80) { o += (char)c; return; }
    int b = to_1252(c);
    char buf[24];
    if (b >= 0 && c >= 0x80) { snprintf(buf, sizeof buf, "\\'%02x", b); o += buf; return; }
    snprintf(buf, sizeof buf, "\\u%d?", (int)(int16_t)c);
    o += buf;
}
std::string ascii_or_escaped(const std::u16string &s)
{
    std::string o; bool ns = false;
    for (char16_t c : s) put_text(o, c, ns);
    if (ns) o += ' ';
    return o;
}
}   // namespace

std::string rtf_write(const doc &d, int from, int to)
{
    int n = d.size();
    if (from < 0) from = 0;
    if (to > n + 1) to = n + 1;
    bool final_mark = to > n;
    if (to > n) to = n;
    /* the fonts and colours the range uses */
    std::vector<std::pair<uint32_t, uint8_t>> fonts;
    std::vector<COLORREF> colors;
    auto font_of = [&](const CF &c) {
        for (size_t i = 0; i < fonts.size(); i++) if (fonts[i].first == c.face && fonts[i].second == c.charset) return (int)i;
        fonts.push_back({ c.face, c.charset }); return (int)fonts.size() - 1;
    };
    auto color_of = [&](COLORREF c) {
        for (size_t i = 0; i < colors.size(); i++) if (colors[i] == c) return (int)i + 1;
        colors.push_back(c); return (int)colors.size();
    };
    for (int i = from; i < to; i++) { const CF &c = d.char_cf(i); font_of(c); if (!(c.effects & CFE_AUTOCOLOR)) color_of(c.color); if (!(c.effects & CFE_AUTOBACKCOLOR)) color_of(c.back); }
    { const CF &c = d.char_cf(to < n ? to : n); font_of(c); if (!(c.effects & CFE_AUTOCOLOR)) color_of(c.color); }

    std::string o = "{\\rtf1\\ansi\\ansicpg1252\\deff0\\nouicompat\\deflang1033{\\fonttbl";
    char buf[128];
    for (size_t i = 0; i < fonts.size(); i++) {
        std::u16string face = interned(fonts[i].first);
        if (face.empty()) face = u"System";
        int cs = fonts[i].second == 1 ? 0 : fonts[i].second;
        snprintf(buf, sizeof buf, "{\\f%d\\fnil\\fcharset%d ", (int)i, cs);
        o += buf;
        std::string enc = cp_encode(cs == 2 ? 1252u : charset_cp(cs, 1252), face);
        for (unsigned char b : enc) {
            if (b == '\\' || b == '{' || b == '}') { o += '\\'; o += (char)b; }
            else if (b < 0x20 || b >= 0x80 || b == ';') { snprintf(buf, sizeof buf, "\\'%02x", b); o += buf; }
            else o += (char)b;
        }
        o += ";}";
    }
    o += "}\r\n";
    if (!colors.empty()) {
        o += "{\\colortbl ;";
        for (COLORREF c : colors) { snprintf(buf, sizeof buf, "\\red%u\\green%u\\blue%u;", c & 0xFF, (c >> 8) & 0xFF, (c >> 16) & 0xFF); o += buf; }
        o += "}\r\n";
    }
    o += "{\\*\\generator Riched20 10.0." TT_WIN_BUILD_STR "}\\viewkind4\\uc1 \r\n";

    bool need_space = false;
    const CF *prev = nullptr;
    CF cur;
    bool in_link = false, saved_valid = false;
    uint32_t link_url = 0;
    CF saved;
    auto end_link = [&]() { if (in_link) { o += "}}}"; in_link = false; need_space = false; if (saved_valid) { cur = saved; prev = &cur; } else prev = nullptr; } };
    auto para_props = [&](const PF &f) {
        o += "\\pard";
        if (f.numbering) {
            o += "{\\pntext\\f0 ";
            o += f.numbering == PFN_BULLET ? "\\'b7" : "1.";
            o += "\\tab}{\\*\\pn";
            o += f.numbering == PFN_BULLET ? "\\pnlvlblt" : "\\pnlvlbody";
            static const char *const styles[] = { "", "", "\\pndec", "\\pnlcltr", "\\pnucltr", "\\pnlcrm", "\\pnucrm" };
            if (f.numbering < 7) o += styles[f.numbering];
            snprintf(buf, sizeof buf, "\\pnstart%d\\pnindent%d", f.numstart, f.numtab); o += buf;
            o += f.numbering == PFN_BULLET ? "{\\pntxtb\\'b7}}" : "{\\pntxta.}}";
        }
        if (f.effects & 1) o += "\\rtlpar";
        int fi = -f.offset, li = f.start + f.offset;
        if (fi) { snprintf(buf, sizeof buf, "\\fi%d", fi); o += buf; }
        if (li) { snprintf(buf, sizeof buf, "\\li%d", li); o += buf; }
        if (f.right) { snprintf(buf, sizeof buf, "\\ri%d", f.right); o += buf; }
        if (f.before) { snprintf(buf, sizeof buf, "\\sb%d", f.before); o += buf; }
        if (f.after) { snprintf(buf, sizeof buf, "\\sa%d", f.after); o += buf; }
        if (f.rule == 3) { snprintf(buf, sizeof buf, "\\sl%d", f.spacing); o += buf; }
        else if (f.rule == 4) { snprintf(buf, sizeof buf, "\\sl-%d", f.spacing); o += buf; }
        else if (f.rule == 5) { snprintf(buf, sizeof buf, "\\sl%d\\slmult1", f.spacing * 12); o += buf; }
        else if (f.rule == 1) o += "\\sl360\\slmult1";
        else if (f.rule == 2) o += "\\sl480\\slmult1";
        for (int t = 0; t < f.ntabs; t++) { snprintf(buf, sizeof buf, "\\tx%d", f.tabs[t]); o += buf; }
        if (f.align == PFA_RIGHT) o += "\\qr"; else if (f.align == PFA_CENTER) o += "\\qc"; else if (f.align == PFA_JUSTIFY) o += "\\qj";
        need_space = true;
    };
    auto char_props = [&](const CF &c) {
        const CF &p0 = prev ? *prev : CF();
        bool all = !prev;
        auto flag = [&](DWORD bit, const char *on, const char *off) {
            if (all ? (c.effects & bit) != 0 : ((c.effects ^ p0.effects) & bit) != 0) { o += (c.effects & bit) ? on : off; need_space = true; }
        };
        if (all || c.face != p0.face || c.charset != p0.charset) { snprintf(buf, sizeof buf, "\\f%d", font_of(c)); o += buf; need_space = true; }
        if (all || ((c.effects ^ p0.effects) & CFE_AUTOCOLOR) || c.color != p0.color) {
            if (!(c.effects & CFE_AUTOCOLOR)) { snprintf(buf, sizeof buf, "\\cf%d", color_of(c.color)); o += buf; need_space = true; }
            else if (!all) { o += "\\cf0"; need_space = true; }
        }
        if (all || ((c.effects ^ p0.effects) & CFE_AUTOBACKCOLOR) || c.back != p0.back) {
            if (!(c.effects & CFE_AUTOBACKCOLOR)) { snprintf(buf, sizeof buf, "\\highlight%d", color_of(c.back)); o += buf; need_space = true; }
            else if (!all) { o += "\\highlight0"; need_space = true; }
        }
        if (all ? (c.effects & CFE_BOLD) || c.weight >= 600 : ((c.effects ^ p0.effects) & CFE_BOLD) != 0) { o += (c.effects & CFE_BOLD) ? "\\b" : "\\b0"; need_space = true; }
        flag(CFE_ITALIC, "\\i", "\\i0");
        if (all ? (c.effects & CFE_UNDERLINE) != 0 : (((c.effects ^ p0.effects) & CFE_UNDERLINE) || c.ultype != p0.ultype)) {
            static const char *const ul[] = { "\\ul", "\\ul", "\\ulw", "\\uldb", "\\uld", "\\uldash", "\\uldashd", "\\uldashdd", "\\ulwave", "\\ulth" };
            o += (c.effects & CFE_UNDERLINE) ? ul[c.ultype < 10 ? c.ultype : 1] : "\\ulnone"; need_space = true;
        }
        flag(CFE_STRIKEOUT, "\\strike", "\\strike0");
        flag(CFE_HIDDEN, "\\v", "\\v0");
        flag(CFE_ALLCAPS, "\\caps", "\\caps0");
        flag(CFE_SMALLCAPS, "\\scaps", "\\scaps0");
        flag(CFE_PROTECTED, "\\protect", "\\protect0");
        if (all ? (c.effects & (CFE_SUBSCRIPT | CFE_SUPERSCRIPT)) != 0 : ((c.effects ^ p0.effects) & (CFE_SUBSCRIPT | CFE_SUPERSCRIPT)) != 0) {
            o += (c.effects & CFE_SUPERSCRIPT) ? "\\super" : (c.effects & CFE_SUBSCRIPT) ? "\\sub" : "\\nosupersub"; need_space = true;
        }
        if (all ? c.offset != 0 : c.offset != p0.offset) { int64_t off = c.offset; snprintf(buf, sizeof buf, off >= 0 ? "\\up%lld" : "\\dn%lld", (long long)((off >= 0 ? off : -off) / 10)); o += buf; need_space = true; }
        if (all || c.height != p0.height) { snprintf(buf, sizeof buf, "\\fs%d", c.height / 10); o += buf; need_space = true; }
        if (all || c.lcid != p0.lcid) { snprintf(buf, sizeof buf, "\\lang%u", c.lcid); o += buf; need_space = true; }
        cur = c; prev = &cur;
    };

    int ps, pe;
    d.para_of(from, &ps, &pe);
    para_props(d.para_pf(pe));
    for (int i = from; i < to; i++) {
        const CF &c = d.char_cf(i);
        char16_t ch = d.text[(size_t)i];
        bool link = (c.effects & CFE_LINK) && c.url;
        if (in_link && (!link || c.url != link_url || ch == u'\r')) end_link();
        if (link && !in_link && ch != u'\r') {
            o += "{\\field{\\*\\fldinst{HYPERLINK \"";
            o += ascii_or_escaped(interned(c.url));
            o += "\" }}{\\fldrslt{";
            in_link = true; link_url = c.url; need_space = false;
            saved_valid = prev != nullptr; if (prev) saved = *prev;
        }
        if (!prev || c != *prev) char_props(c);
        if (ch == u'\r') {
            o += "\\par\r\n";
            need_space = false;
            if (i + 1 < to || final_mark) { d.para_of(i + 1, &ps, &pe); para_props(d.para_pf(pe)); }
            continue;
        }
        put_text(o, ch, need_space);
    }
    end_link();
    if (final_mark) {
        if (!prev) char_props(d.char_cf(n));
        o += "\\par\r\n";
    }
    o += "}\r\n";
    return o;
}

}   // namespace tt_re
