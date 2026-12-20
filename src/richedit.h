/* RichEdit (riched20/msftedit/riched32): the document model shared by the control (src/richedit.cpp)
 * and the RTF reader/writer (src/richedit_rtf.cpp). */
#pragma once
#include "titania.h"
#include <string>
#include <vector>

typedef DWORD COLORREF;

namespace tt_re {

/* CHARFORMAT effects (richedit.h) */
enum : DWORD {
    CFE_BOLD = 0x1, CFE_ITALIC = 0x2, CFE_UNDERLINE = 0x4, CFE_STRIKEOUT = 0x8, CFE_PROTECTED = 0x10, CFE_LINK = 0x20,
    CFE_SMALLCAPS = 0x40, CFE_ALLCAPS = 0x80, CFE_HIDDEN = 0x100, CFE_OUTLINE = 0x200, CFE_SHADOW = 0x400, CFE_EMBOSS = 0x800,
    CFE_IMPRINT = 0x1000, CFE_DISABLED = 0x2000, CFE_REVISED = 0x4000, CFE_SUBSCRIPT = 0x10000, CFE_SUPERSCRIPT = 0x20000,
    CFE_AUTOBACKCOLOR = 0x04000000, CFE_AUTOCOLOR = 0x40000000,
};
/* PARAFORMAT values */
enum { PFA_LEFT = 1, PFA_RIGHT = 2, PFA_CENTER = 3, PFA_JUSTIFY = 4 };
enum { PFN_BULLET = 1, PFN_ARABIC = 2, PFN_LCLETTER = 3, PFN_UCLETTER = 4, PFN_LCROMAN = 5, PFN_UCROMAN = 6 };
enum { PFNS_PAREN = 0, PFNS_PARENS = 0x100, PFNS_PERIOD = 0x200, PFNS_PLAIN = 0x300, PFNS_NONUMBER = 0x400 };

/* a character format; faces and link targets are interned strings (index 0 = none) */
struct CF {
    uint16_t face = 0;
    int32_t height = 200;         /* twips */
    uint32_t effects = CFE_AUTOCOLOR | CFE_AUTOBACKCOLOR;
    COLORREF color = 0, back = 0;
    uint16_t weight = 400;
    int16_t spacing = 0;
    uint16_t kerning = 0;
    uint8_t charset = 1 /* DEFAULT_CHARSET */, pitch = 0;
    int32_t offset = 0;           /* twips, positive: up */
    uint8_t ultype = 1;           /* CFU_UNDERLINE */
    uint16_t url = 0;             /* the HYPERLINK field's target */
    uint32_t lcid = 0x409;
    bool operator==(const CF &o) const
    {
        return face == o.face && height == o.height && effects == o.effects && color == o.color && back == o.back && weight == o.weight &&
               spacing == o.spacing && kerning == o.kerning && charset == o.charset && pitch == o.pitch && offset == o.offset && ultype == o.ultype && url == o.url && lcid == o.lcid;
    }
    bool operator!=(const CF &o) const { return !(*this == o); }
};
/* a paragraph format (lengths in twips) */
struct PF {
    int32_t start = 0, right = 0, offset = 0;
    uint16_t align = PFA_LEFT;
    uint16_t numbering = 0, numstyle = 0, numstart = 0, numtab = 0;
    uint16_t label = 0;           /* interned bullet/number text from \pntext/\listtext when there is no \pn */
    int16_t ntabs = 0;
    int32_t tabs[32] = {};
    int32_t before = 0, after = 0, spacing = 0;
    uint8_t rule = 0;             /* bLineSpacingRule */
    uint16_t effects = 0;
    bool operator==(const PF &o) const
    {
        if (start != o.start || right != o.right || offset != o.offset || align != o.align || numbering != o.numbering || numstyle != o.numstyle ||
            numstart != o.numstart || numtab != o.numtab || label != o.label || ntabs != o.ntabs || before != o.before || after != o.after ||
            spacing != o.spacing || rule != o.rule || effects != o.effects) return false;
        for (int i = 0; i < ntabs; i++) if (tabs[i] != o.tabs[i]) return false;
        return true;
    }
    bool operator!=(const PF &o) const { return !(*this == o); }
};

/* interned strings shared by all controls of the process (faces, URLs, labels) */
uint16_t intern(const std::u16string &s);
std::u16string interned(uint16_t i);

/* text with formats: paragraphs end with '\r' (the last one has no stored mark, its format is end_pf).
 * cf/pf hold one table index per character; pf is meaningful at the '\r' characters. */
struct doc {
    std::u16string text;
    std::vector<uint16_t> cf, pf;
    std::vector<CF> cfs;
    std::vector<PF> pfs;
    uint16_t end_pf = 0;
    uint16_t end_cf = 0;          /* the format of the final paragraph mark */
    doc() { cfs.push_back(CF()); pfs.push_back(PF()); }
    uint16_t cf_index(const CF &c)
    {
        for (size_t i = 0; i < cfs.size(); i++) if (cfs[i] == c) return (uint16_t)i;
        if (cfs.size() >= 0xFFFF) return 0;
        cfs.push_back(c); return (uint16_t)(cfs.size() - 1);
    }
    uint16_t pf_index(const PF &p)
    {
        for (size_t i = 0; i < pfs.size(); i++) if (pfs[i] == p) return (uint16_t)i;
        if (pfs.size() >= 0xFFFF) return 0;
        pfs.push_back(p); return (uint16_t)(pfs.size() - 1);
    }
    int size() const { return (int)text.size(); }
    /* the paragraph containing position p: [*ps, *pe), pe is the '\r' or size() */
    void para_of(int p, int *ps, int *pe) const
    {
        int n = size();
        if (p > n) p = n;
        int s = p; while (s > 0 && text[s - 1] != u'\r') s--;
        int e = p; while (e < n && text[e] != u'\r') e++;
        *ps = s; *pe = e;
    }
    const PF &para_pf(int pe) const { return pfs[pe < size() ? pf[pe] : end_pf]; }
    const CF &char_cf(int p) const { return cfs[p < size() ? cf[p] : end_cf]; }
    void push(char16_t c, uint16_t cfi, uint16_t pfi) { text.push_back(c); cf.push_back(cfi); pf.push_back(pfi); }
};

/* RTF -> doc. base: the format text starts with (the control's default). The final paragraph mark of
 * the stream is dropped when strip_last (a whole-document load). Returns false on malformed input
 * that leaves nothing. */
bool rtf_read(const char *data, size_t n, const CF &base, const PF &base_pf, bool strip_last, doc *out, bool *eof_err = nullptr, bool allow_bare_brace = false);
/* doc range [from, to) -> RTF (the final \par included when the range reaches the end) */
std::string rtf_write(const doc &d, int from, int to);
/* code page bytes -> UTF-16 (1252 built in, others through iconv) */
std::u16string cp_decode(unsigned cp, const char *s, size_t n);
std::string cp_encode(unsigned cp, const std::u16string &s);
bool is_rtf(const char *s, size_t n);

}   // namespace tt_re
