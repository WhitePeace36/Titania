#pragma once
/* Registry names out of files, tables and scripts are counted; the registry functions take C strings, for which a name ends at
 * its first NUL, and "" or "\" is the key of the handle: a tree delete then empties the key above, or a whole root. */
#include <string_view>

/* key has no NUL and at least one component. Ask before deleting a tree by a name from outside */
static inline bool tt_reg_names_a_key(std::u16string_view key)
{
    return key.find(u'\0') == key.npos && key.find_first_not_of(u'\\') != key.npos;
}
