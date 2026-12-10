/*
 * The Shell Link (.lnk) binary format ([MS-SHLLINK]), host-side: no Windows calls, so both the
 * COM object (src/shelllink.cpp: IShellLink, IPersistFile, IPersistStream) and the desktop
 * integration (src/shortcuts.cpp, which runs without a Windows thread) use it.
 */
#pragma once
#include "titania.h"
#include <string>
#include <vector>

typedef std::basic_string<WCHAR> tt_wstr;

enum : DWORD {
    LNK_HAS_IDLIST = 0x1, LNK_HAS_LINKINFO = 0x2, LNK_HAS_NAME = 0x4, LNK_HAS_RELPATH = 0x8, LNK_HAS_WORKDIR = 0x10,
    LNK_HAS_ARGS = 0x20, LNK_HAS_ICON = 0x40, LNK_UNICODE = 0x80, LNK_FORCE_NO_LINKINFO = 0x100, LNK_HAS_EXP_STRING = 0x200,
    LNK_SEPARATE_PROCESS = 0x400, LNK_HAS_DARWIN = 0x1000, LNK_RUNAS = 0x2000, LNK_HAS_EXP_ICON = 0x4000,
};

struct tt_lnk {
    tt_wstr path;          /* target, absolute Windows path: environment block > LinkInfo > ID list */
    tt_wstr env_target;    /* EnvironmentVariableDataBlock target, unexpanded ("%ProgramFiles%\...") */
    tt_wstr desc, relpath, workdir, args, icon;
    tt_wstr icon_env;      /* IconEnvironmentDataBlock, unexpanded */
    tt_wstr darwin;        /* Windows Installer descriptor of an advertised shortcut */
    std::vector<uint8_t> idlist;   /* the ID list as stored (items + terminator) when it is not a file path */
    std::vector<std::vector<uint8_t>> blocks;   /* the other extra data blocks, whole (size, signature, data) */
    int icon_index = 0, show = 1;
    WORD hotkey = 0;
    DWORD attrs = 0, size = 0, extra_flags = 0;   /* extra_flags: RunAs etc., kept as read */
    uint64_t ctime = 0, atime = 0, wtime = 0;    /* FILETIME of the target */
};

/* parse a .lnk image; false when it is not one (bad header size or CLSID, truncated sections) */
bool tt_lnk_parse(const uint8_t *data, size_t n, tt_lnk &out);
/* the .lnk image of l: Unicode strings, an ID list and a LinkInfo for drive paths */
std::vector<uint8_t> tt_lnk_build(const tt_lnk &l);
/* SLDF_* of l (LNK_*) */
DWORD tt_lnk_flags(const tt_lnk &l);
/* extra data blocks by signature: the whole block ("" = none), set (false = not a block), remove */
std::vector<uint8_t> tt_lnk_block(const tt_lnk &l, DWORD sig);
bool tt_lnk_set_block(tt_lnk &l, const uint8_t *block, size_t n);
bool tt_lnk_remove_block(tt_lnk &l, DWORD sig);
/* drops the blocks that name the target in another way: the link gets a new one */
void tt_lnk_new_target(tt_lnk &l);
/* shell items of a real ID list (My Computer, drive, file entries) -> "C:\dir\file"; "" when the
 * list names something else (control panel, network, other virtual folders) */
tt_wstr tt_lnk_idlist_path(const uint8_t *ids, size_t n);
/* "C:\dir\file" -> ID list with those shell items (items + terminator); last item is a folder
 * when is_dir */
std::vector<uint8_t> tt_lnk_path_idlist(const tt_wstr &path, bool is_dir, DWORD size, uint64_t wtime);
/* one file entry of an ID list (type 0x3x): its long name ("" = not one), and the entry for a name */
tt_wstr tt_lnk_item_name(const uint8_t *item, size_t cb);
std::vector<uint8_t> tt_lnk_file_item(const tt_wstr &name, bool is_dir, DWORD size, uint64_t wtime);
