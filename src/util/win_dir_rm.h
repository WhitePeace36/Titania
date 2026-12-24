/*
 * Shared Win32/WinRT UTF-16 path joining, relative-path safety, unique sibling
 * naming, and reparse-safe recursive directory deletion (windows_storage.cpp,
 * winrt_classes_ext.cpp). Never traverses root or child FILE_ATTRIBUTE_REPARSE_POINT.
 */
#pragma once

#include "titania.h"
#include "find_end.h"
#include "win_path.h"
#include <stdio.h>
#include <string>

static inline std::u16string tt_win_join_u16(const std::u16string &dir, const std::u16string &child)
{
    if (dir.empty()) return child;
    if (dir.back() == u'\\' || dir.back() == u'/') return dir + child;
    return dir + u"\\" + child;
}

static inline bool tt_win_is_safe_rel_path(const std::u16string &rel)
{
    if (rel.empty() || rel[0] == u'\\' || rel[0] == u'/') return false;
    if (rel.find(u':') != std::u16string::npos) return false;
    size_t pos = 0;
    while (pos < rel.size()) {
        size_t sep = rel.find_first_of(u"\\/", pos);
        size_t end = (sep == std::u16string::npos) ? rel.size() : sep;
        if (!tt_is_safe_win_child_name(rel.data() + pos, end - pos)) return false;
        if (sep == std::u16string::npos) break;
        pos = sep + 1;
        if (pos == rel.size()) return false;
    }
    return true;
}

static inline std::u16string tt_win_unique_sibling_path(const std::u16string &parent,
                                                        const std::u16string &desired,
                                                        bool is_folder)
{
    auto get_attrs = (DWORD (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetFileAttributesW");
    std::u16string base = tt_win_join_u16(parent, desired);
    if (!get_attrs || get_attrs((const WCHAR *)base.c_str()) == 0xFFFFFFFFu) return base;
    std::u16string stem = desired, ext;
    if (!is_folder) {
        size_t dot = desired.find_last_of(u'.');
        if (dot != std::u16string::npos && dot > 0) {
            stem = desired.substr(0, dot);
            ext = desired.substr(dot);
        }
    }
    for (unsigned n = 2; n <= 1000; ++n) {
        char num[24];
        snprintf(num, sizeof(num), " (%u)", n);
        std::u16string cand_name = stem;
        for (const char *p = num; *p; ++p) cand_name.push_back((char16_t)*p);
        cand_name += ext;
        std::u16string cand = tt_win_join_u16(parent, cand_name);
        if (get_attrs((const WCHAR *)cand.c_str()) == 0xFFFFFFFFu) return cand;
    }
    return base;
}

static inline bool tt_win_delete_dir_tree(const std::u16string &dir_path, int depth = 0)
{
    if (depth > 64 || dir_path.empty()) return false;
    struct FindDataW_ {
        DWORD attrs;
        DWORD ctLo, ctHi, atLo, atHi, wtLo, wtHi;
        DWORD szHi, szLo, r0, r1;
        WCHAR fileName[260];
        WCHAR altName[14];
    };
    auto get_attrs  = (DWORD (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "GetFileAttributesW");
    auto find_first = (HANDLE (WINAPI *)(const WCHAR *, void *))tt_builtin_lookup("kernel32", "FindFirstFileW");
    auto find_next  = (BOOL (WINAPI *)(HANDLE, void *))tt_builtin_lookup("kernel32", "FindNextFileW");
    auto find_close = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FindClose");
    auto del_file   = (BOOL (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "DeleteFileW");
    auto rm_dir     = (BOOL (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "RemoveDirectoryW");
    if (!get_attrs || !rm_dir) return false;

    DWORD attr = get_attrs((const WCHAR *)dir_path.c_str());
    if (attr == 0xFFFFFFFFu) return false;
    /* Never recurse into symlinks/junctions (FILE_ATTRIBUTE_REPARSE_POINT) or non-directories. */
    if (!(attr & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) || (attr & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */))
        return rm_dir((const WCHAR *)dir_path.c_str()) != FALSE;

    if (find_first && find_next && find_close && del_file) {
        std::u16string pat = tt_win_join_u16(dir_path, u"*");
        FindDataW_ fd = {};
        HANDLE fh = find_first((const WCHAR *)pat.c_str(), &fd);
        if (fh && fh != (HANDLE)(intptr_t)-1) {
            do {
                fd.fileName[259] = 0;
                size_t clen = 0;
                while (clen < 260 && fd.fileName[clen]) clen++;
                if (!tt_is_safe_win_child_name(fd.fileName, clen)) continue;
                std::u16string full = tt_win_join_u16(dir_path, std::u16string((const char16_t *)fd.fileName, clen));
                if (fd.attrs & 0x10u) {
                    if (fd.attrs & 0x400u)
                        rm_dir((const WCHAR *)full.c_str());
                    else
                        tt_win_delete_dir_tree(full, depth + 1);
                } else {
                    del_file((const WCHAR *)full.c_str());
                }
            } while (find_next(fh, &fd));
            DWORD fe = tt_get_last_error();
            find_close(fh);
            if (tt_find_broke_off(fe)) { tt_set_last_error(fe); return false; }
        } else {
            DWORD fe = tt_get_last_error();
            if (tt_find_broke_off(fe)) { tt_set_last_error(fe); return false; }
        }
    }
    return rm_dir((const WCHAR *)dir_path.c_str()) != FALSE;
}
