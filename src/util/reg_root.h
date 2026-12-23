#pragma once
/* The registry root a path begins with, by its long or short name in any case ("HKEY_LOCAL_MACHINE\...", "hklm\..."). */
#include "ascii.h"
#include <stddef.h>
#include <stdint.h>
#include <string_view>

/* null: the first component is none. *sub: what follows its backslash */
static inline void *tt_reg_root(std::u16string_view path, std::u16string_view *sub)
{
    static constexpr struct { std::string_view full, abbr; uint32_t h; } roots[] = {
        { "HKEY_CLASSES_ROOT", "HKCR", 0x80000000u }, { "HKEY_CURRENT_USER", "HKCU", 0x80000001u },
        { "HKEY_LOCAL_MACHINE", "HKLM", 0x80000002u }, { "HKEY_USERS", "HKU", 0x80000003u },
        { "HKEY_CURRENT_CONFIG", "HKCC", 0x80000005u } };
    size_t n = path.find(u'\\');
    std::u16string_view name = path.substr(0, n);
    for (const auto &r : roots)
        if (tt_u16_ascii_ieq(name, r.full) || tt_u16_ascii_ieq(name, r.abbr)) {
            *sub = n == path.npos ? std::u16string_view() : path.substr(n + 1);
            return (void *)(intptr_t)(int32_t)r.h;   /* sign-extended, as HKEY_LOCAL_MACHINE is */
        }
    return nullptr;
}
