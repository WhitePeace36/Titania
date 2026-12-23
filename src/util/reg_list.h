#pragma once
/* All subkey names or all values of a key as they are at one moment. Reading them one by one by index skips an entry when
 * another process deletes one before it, and gives one twice when it adds one. Defined in src/registry.cpp: handle, access
 * rights, WOW64 view and the merged HKEY_CLASSES_ROOT as with RegEnumKeyExW and RegEnumValueW, and their order. Returns 0
 * or a Windows error, with an empty list: an unreadable key is not an empty one. (HKEY_PERFORMANCE_*, also as
 * Perflib\009 and Perflib\CurrentLanguage: the values Global and Costly.) */
#include "titania.h"
#include <string>
#include <vector>

struct tt_reg_item { std::u16string name; DWORD type; std::vector<uint8_t> data; };
LONG tt_reg_list_keys(HANDLE key, std::vector<std::u16string> &names);
LONG tt_reg_list_values(HANDLE key, std::vector<tt_reg_item> &items);
/* the error means that the key is not there (any more): nothing is in it. Any other error: nobody knows what is in it */
inline bool tt_reg_gone(LONG err) { return err == 2 /* ERROR_FILE_NOT_FOUND */ || err == 1018 /* ERROR_KEY_DELETED */; }
