/* An id of a process or thread as Linux has it (the names under /proc, kill), from Windows' and back (src/util/win_id.h) */
#pragma once
static inline unsigned long linux_id(unsigned long id) { return id / 4 - 1; }
static inline unsigned long windows_id(unsigned long id) { return id ? 4 * id + 4 : 0; }
