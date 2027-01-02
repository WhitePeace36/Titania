#pragma once
/* Windows 11's East Asian fonts: the English name and the one in the font's own language (a program may ask for either, and is told
 * the English one: recorded on 26100, sweep212 lang.CreateFontW and lang.IDWriteFontCollection), and the host's families that
 * stand in for a font that is not installed, best first. Shared by GDI (gdi_text.cpp) and DirectWrite (dwrite.cpp). */
#include "ascii.h"
#include <string_view>

struct tt_ea_font { const char *name; const char16_t *own; /* nullptr: the same name */ const char *lang; const char *const *hosts; };
extern const tt_ea_font tt_ea_fonts[33];

/* the English name of a font asked for by its own one, else nullptr */
static inline const char *tt_ea_english(std::u16string_view name)
{
    if (name.empty() || name[0] < 0x80) return nullptr;   /* no own name begins with an ASCII character */
    for (const tt_ea_font &f : tt_ea_fonts) if (f.own && tt_u16_ieq(name, std::u16string_view(f.own))) return f.name;
    return nullptr;
}
