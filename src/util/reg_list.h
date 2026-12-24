#pragma once
/* All subkey names or all values of a key as they are at one moment. Reading them one by one by index skips an entry when
 * another process deletes one before it, and gives one twice when it adds one. Defined in src/registry.cpp: handle, access
 * rights, WOW64 view and the merged HKEY_CLASSES_ROOT as with RegEnumKeyExW and RegEnumValueW, and their order. Returns 0
 * or a Windows error, with an empty list: an unreadable key is not an empty one. (HKEY_PERFORMANCE_*, also as
 * Perflib\009 and Perflib\CurrentLanguage: the values Global and Costly.) */
#include "titania.h"
#include "reg_name.h"
#include <string>
#include <vector>

/* a name from a list may hold NULs: made fit for the functions that take a C string (RegOpenKeyExW of Titania and the like) */
void tt_reg_counted_name(std::u16string *name);

struct tt_reg_item { std::u16string name; DWORD type; std::vector<uint8_t> data; };
LONG tt_reg_list_keys(HANDLE key, std::vector<std::u16string> &names);
LONG tt_reg_list_values(HANDLE key, std::vector<tt_reg_item> &items);
/* one value, type and data of the same moment (two calls, for the size and for the data, fail when it grows in between) */
LONG tt_reg_nt_query_value(HANDLE key, const std::u16string &name, DWORD *type, std::vector<uint8_t> *data, std::u16string *stored_name);
/* as reg.exe and SHDeleteKey delete (Win11 26100): a subkey that refuses stays, and with it the keys above it and their values:
 * ERROR_ACCESS_DENIED, some: other keys were deleted. Of HKEY_CLASSES_ROOT the user's key goes when there is one, else the
 * machine's, at every level. Inside a tree a link is deleted and never followed; a named key that is a link is followed, as on
 * Windows. keep, or no sub: only the subkeys go, not the key and its values. sam: a view (KEY_WOW64_*KEY); a root key has none of its own */
LONG tt_reg_delete_listable(HANDLE key, const char16_t *sub, DWORD sam, bool *some, bool keep = false);
/* RegDeleteTree for Titania's own callers, in the view of sam (KEY_WOW64_*KEY). RegDeleteTree on HKEY_CLASSES_ROOT empties the
 * user's and the machine's key, as on Windows; this takes the user's when there is one, else the machine's, and leaves the
 * other whole: who removes one registration calls this, and once. It never empties the key of the handle: a name
 * without a component, or with a NUL (a counted name, cut), is ERROR_INVALID_PARAMETER. The root of a hive refuses whole; below_hive:
 * of one that was loaded from a file the subkeys go, it stays with its values, as RegDeleteTree does it (q1440.root.reg_import_minus_key.*) */
LONG tt_reg_delete_tree(HANDLE key, std::u16string_view sub, DWORD sam = 0, bool below_hive = false);
/* of an open key: 1 volatile, 2 a link; *user_flags, which may be null: its Wow64 flags */
uint32_t tt_reg_key_flags(HANDLE key, uint32_t *user_flags);
/* a hive's files could not be read: what is not found may be there */
bool tt_reg_unread(void);
/* the same for the hive of one key (a root key too): the Windows error, 0: it was read, or it has no files. Asked before a key is
 * looked for: the hive may be read in between */
LONG tt_reg_load_error(HANDLE key);
/* the error means that the key is not there (any more): nothing is in it. Any other error: nobody knows what is in it */
inline bool tt_reg_gone(LONG err) { return (err == 2 /* ERROR_FILE_NOT_FOUND */ || err == 1018 /* ERROR_KEY_DELETED */) && !tt_reg_unread(); }
