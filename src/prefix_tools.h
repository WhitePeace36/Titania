#pragma once
#include <stddef.h>

/* CLI subcommands: --clone-prefix, --reset-prefix, --kill-prefix.
 * Returns -1 if argv[ai] is not one of them, else exit status (0/1/2). */
int tt_prefix_tools_main(int argc, char **argv, int ai);

/* Optional Z: containment (--no-z-drive / TITANIA_NO_Z_DRIVE=1). */
bool tt_no_z_drive(void);
void tt_set_no_z_drive(bool on);
void tt_no_z_register_exe_dir(const char *exe_unix);
const char *tt_no_z_exe_drive_root(char drive_lower);
char tt_no_z_exe_drive_match(const char *unix_abs, size_t *prefix_len);

/* Optional Linux Landlock prefix containment (--sandbox / TITANIA_LANDLOCK=1|strict).
 * Returns false only when TITANIA_LANDLOCK=strict fails to enforce containment. */
bool tt_landlock_apply(const char *exe_unix);
