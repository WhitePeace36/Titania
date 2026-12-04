/* The Windows skeleton (gen/skeleton.txt): what a fresh Windows 10 22H2 x64 install has that programs look for.
 * src/skeleton.cpp: the table, the directories and files of a prefix, titania --check-prefix; src/registry.cpp:
 * the keys and values. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string>

enum { TT_SKEL_DIR, TT_SKEL_FILE, TT_SKEL_KEY, TT_SKEL_VALUE };
struct tt_skel_entry {
    unsigned char kind, type;   /* TT_SKEL_*; a value's REG_* type (REG_SZ, REG_EXPAND_SZ, REG_BINARY, REG_DWORD) */
    const char *path;           /* C:\... or HKLM\... / HKCU\..., with {USER} and {SID} */
    const char *name;           /* a value's name ("" the default value) */
    const char *data;           /* a file's content, a value's data (a REG_DWORD's 4 bytes, a REG_BINARY's bytes or "{SIDBIN}");
                                 * "*" (len 1): any (only checked) */
    unsigned len;
    const char *owner;          /* "": the skeleton creates it; "seed": other Titania code; else a pending topic, "redist", "gap" */
};

const tt_skel_entry *tt_skeleton_entries(size_t *n);
/* the version of the list with the values of its placeholders: what a prefix's stamps record */
std::string tt_skeleton_stamp(void);
/* {SIDBIN} (a REG_BINARY value's data): the user's SID in binary form */
std::string tt_skeleton_sid_binary(void);
/* {USER} and {SID} replaced */
std::string tt_skeleton_expand(const char *s);
/* the directories and files a prefix lacks, created (prefix_init; once per stamp) */
void tt_skeleton_prefix_init(const char *prefix);
/* titania --check-prefix [PREFIX] */
int tt_check_prefix_main(int argc, char **argv, int ai);

/* src/registry.cpp: the keys and values, once per stamp (seed_defaults); for --check-prefix the registry as it is
 * (loaded without seeding: nothing written), each key/value entry reported with its state (0 there, 1 missing,
 * 2 another value: have) and whether the registry's stamp is current */
enum { TT_SKEL_OK, TT_SKEL_MISSING, TT_SKEL_DIFFERS, TT_SKEL_LINKED /* files: behind a symbolic link, left alone */ };
bool tt_reg_skeleton_check(void (*report)(const tt_skel_entry &e, int state, const std::string &have));
