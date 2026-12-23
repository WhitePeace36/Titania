#pragma once
/* For a walk through a registry tree that opens every subkey by its name, as reg.exe, regedit and SHCopyKey do. */
#include "reg_list.h"
#include <algorithm>

/* a name of tt_reg_list_keys as such a walk opens it: a C string, so "a<NUL>b" is "a" (Win11 26100, q1440.nul.*). "<NUL>x" would be the key
 * itself, and a stack overflow ends Windows' programs there: it keeps its counted name */
static inline std::u16string tt_reg_walk_name(std::u16string name)
{
    if (name[0]) name.resize(std::min(name.find(u'\0'), name.size()));
    else tt_reg_counted_name(&name);
    return name;
}

LONG tt_reg_key_names(HANDLE key, std::u16string *name, std::u16string *cls, std::u16string *path, int *hive, uint64_t *time);   /* registry.cpp */
/* a key that a walk is in, with the one before it: a walk without an end is one that comes to a key it is in, and only a link leads there */
struct tt_reg_level {
    const tt_reg_level *before;
    std::u16string path;   /* by its place, whatever the way to it was; empty: not known */
    explicit tt_reg_level(HANDLE key, const tt_reg_level *b = nullptr) : before(b)
    {
        static const char16_t *const hives[] = { u"\\M", u"\\U", u"\\U", u"\\A", u"\\" };
        std::u16string name, cls, below;
        int hive;
        if (!tt_reg_key_names(key, &name, &cls, &below, &hive, nullptr)) path = hives[hive] + ((hive == 1 ? u"\\(user)" : u"") + below);
    }
    bool again() const
    {
        for (const tt_reg_level *l = before; l && !path.empty(); l = l->before) if (l->path == path) return true;
        return false;
    }
    /* key is one that the walk is in, or below one */
    bool holds(const tt_reg_level &key) const
    {
        for (const tt_reg_level *l = this; l; l = l->before)
            if (!l->path.empty() && !key.path.compare(0, l->path.size(), l->path) && (key.path.size() == l->path.size() || key.path[l->path.size()] == u'\\' || l->path == u"\\")) return true;
        return false;
    }
};
