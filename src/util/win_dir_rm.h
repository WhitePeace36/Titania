/*
 * Shared Win32/WinRT UTF-16 path joining, relative-path safety, unique sibling
 * naming, and reparse-safe recursive directory deletion (windows_storage.cpp,
 * winrt_classes_ext.cpp). Never traverses root or child FILE_ATTRIBUTE_REPARSE_POINT.
 */
#pragma once

#include "titania.h"
#include "find_end.h"
#include "str_conv.h"
#include "try_alloc.h"
#include "win_path.h"
#include <set>
#include <stdio.h>
#include <string>
#include <sys/stat.h>
#include <vector>

#define TT_DIR_RM_K32_(name, ...) \
    ({ static void *tt_cb_slot_; (__VA_ARGS__)tt_cached_builtin(&tt_cb_slot_, "" "kernel32", "" name); })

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
    auto get_attrs = TT_DIR_RM_K32_("GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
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

static inline bool tt_win_dir_id(const std::u16string &dir_path, std::pair<dev_t, ino_t> &id)
{
    tt::U8 u8((const WCHAR *)dir_path.c_str());
    char *u = u8.c_str() ? tt_win_to_unix(u8.c_str()) : nullptr;
    if (!u) return false;
    struct stat st;
    bool ok = !lstat(u, &st) && S_ISDIR(st.st_mode);
    free(u);
    if (ok) id = { st.st_dev, st.st_ino };
    return ok;
}

static inline bool tt_win_delete_dir_tree(const std::u16string &dir_path)
{
    if (dir_path.empty()) return false;
    struct FindDataW_ {
        DWORD attrs;
        DWORD ctLo, ctHi, atLo, atHi, wtLo, wtHi;
        DWORD szHi, szLo, r0, r1;
        WCHAR fileName[260];
        WCHAR altName[14];
    };
    auto get_attrs  = TT_DIR_RM_K32_("GetFileAttributesW", DWORD (WINAPI *)(const WCHAR *));
    auto find_first = TT_DIR_RM_K32_("FindFirstFileW", HANDLE (WINAPI *)(const WCHAR *, void *));
    auto find_next  = TT_DIR_RM_K32_("FindNextFileW", BOOL (WINAPI *)(HANDLE, void *));
    auto find_close = TT_DIR_RM_K32_("FindClose", BOOL (WINAPI *)(HANDLE));
    auto del_file   = TT_DIR_RM_K32_("DeleteFileW", BOOL (WINAPI *)(const WCHAR *));
    auto rm_dir     = TT_DIR_RM_K32_("RemoveDirectoryW", BOOL (WINAPI *)(const WCHAR *));
    if (!get_attrs || !rm_dir) return false;

    struct Frame { std::u16string path; bool is_root; bool expanded; bool has_id; std::pair<dev_t, ino_t> did; };
    std::vector<Frame> stack;
    std::set<std::pair<dev_t, ino_t>> active;
    if (!tt::try_vec_grow(stack, 1)) return false;
    stack.push_back({ dir_path, true, false, false, {} });
    bool root_ok = false;

    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        if (!stack[top].expanded) {
            std::u16string cur_path = stack[top].path;
            bool is_root = stack[top].is_root;
            DWORD attr = get_attrs((const WCHAR *)cur_path.c_str());
            if (attr == 0xFFFFFFFFu) {
                stack.pop_back();
                if (is_root) return false;
                continue;
            }
            /* Never recurse into symlinks/junctions (FILE_ATTRIBUTE_REPARSE_POINT) or non-directories. */
            if (!(attr & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */) || (attr & 0x400u /* FILE_ATTRIBUTE_REPARSE_POINT */)) {
                stack.pop_back();
                bool ok = rm_dir((const WCHAR *)cur_path.c_str()) != FALSE;
                if (is_root) return ok;
                continue;
            }
            std::pair<dev_t, ino_t> did{};
            if (tt_win_dir_id(cur_path, did)) {
                if (active.count(did)) {
                    stack.pop_back();
                    if (is_root) return false;
                    continue;
                }
                if (!tt::try_alloc_probe(sizeof(did) + 64u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return false;
                }
                active.insert(did);
                stack[top].has_id = true;
                stack[top].did = did;
            }
            stack[top].expanded = true;
            if (find_first && find_next && find_close && del_file) {
                std::u16string pat = tt_win_join_u16(cur_path, u"*");
                FindDataW_ fd = {};
                HANDLE fh = find_first((const WCHAR *)pat.c_str(), &fd);
                if (fh && fh != (HANDLE)(intptr_t)-1) {
                    std::vector<Frame> kids;
                    bool oom = false;
                    do {
                        fd.fileName[259] = 0;
                        size_t clen = 0;
                        while (clen < 260 && fd.fileName[clen]) clen++;
                        if (!tt_is_safe_win_child_name(fd.fileName, clen)) continue;
                        std::u16string full = tt_win_join_u16(cur_path, std::u16string((const char16_t *)fd.fileName, clen));
                        if (fd.attrs & 0x10u) {
                            if (fd.attrs & 0x400u)
                                rm_dir((const WCHAR *)full.c_str());
                            else {
                                if (!tt::try_vec_grow(kids, kids.size() + 1)) { oom = true; break; }
                                kids.push_back({ std::move(full), false, false, false, {} });
                            }
                        } else {
                            del_file((const WCHAR *)full.c_str());
                        }
                    } while (find_next(fh, &fd));
                    DWORD fe = tt_get_last_error();
                    find_close(fh);
                    if (oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
                    if (tt_find_broke_off(fe)) { tt_set_last_error(fe); return false; }
                    if (!kids.empty()) {
                        size_t need = 0;
                        if (!tt::checked_add(stack.size(), kids.size(), &need) || !tt::try_vec_grow(stack, need)) {
                            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                            return false;
                        }
                        for (size_t i = kids.size(); i-- > 0;)
                            stack.push_back(std::move(kids[i]));
                    }
                } else {
                    DWORD fe = tt_get_last_error();
                    if (tt_find_broke_off(fe)) { tt_set_last_error(fe); return false; }
                }
            }
        } else {
            Frame cur = std::move(stack.back());
            stack.pop_back();
            if (cur.has_id) active.erase(cur.did);
            bool ok = rm_dir((const WCHAR *)cur.path.c_str()) != FALSE;
            if (cur.is_root) root_ok = ok;
        }
    }
    return root_ok;
}
#undef TT_DIR_RM_K32_
