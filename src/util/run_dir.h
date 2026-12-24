#pragma once
#include <cstddef>
/* Where the processes of a user meet (pipes, named objects, share locks, jobs, COM, the process list): the one rule for all of them, so
 * that no two disagree (bug: with an XDG_RUNTIME_DIR that does not exist pipes and sections met in /tmp, the process list and COM
 * nowhere). $XDG_RUNTIME_DIR/<name> when that directory can be used and nobody else can change it, else tt_tmp_private_dir(name):
 * /tmp/<name>-<uid>, whatever TMPDIR says. False, "": neither is private to us. */
bool tt_shared_run_dir(const char *name, char *out, size_t n);   /* src/orpc.cpp */
