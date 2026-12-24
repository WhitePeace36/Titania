#pragma once
/* Process and thread ids as programs see them. Windows' are multiples of 4 and its calls ignore the low two bits (recorded on 26100:
 * OpenProcess with id+1 to id+3 opens the same process, 5 is System, 1 to 3 nothing). Inside Titania, in its files, shared memory and
 * messages an id is always Linux'; it changes only where a program reads it (tt_win_id) or gives it (tt_linux_id): Linux id = id / 4 - 1 */
#include <cstdint>
#include <sys/types.h>

constexpr pid_t TT_SYSTEM_ID = 0x40000000;   /* System's inside (Linux' PID_MAX_LIMIT is 0x400000): 4 for a program */

/* 0 (none, Idle) stays 0 */
constexpr uint32_t tt_win_id(uint32_t id) { return id ? 4u * id + 4u : 0u; }
/* never negative; an id that no process has for 1 to 3 */
constexpr pid_t tt_linux_id(uint32_t id) { return id ? (pid_t)(id / 4 + (id < 8 ? 0x3FFFFFFFu : -1u)) : 0; }

static_assert(tt_win_id(TT_SYSTEM_ID) == 4 && tt_linux_id(4) == TT_SYSTEM_ID && tt_linux_id(7) == TT_SYSTEM_ID && tt_linux_id(3) == TT_SYSTEM_ID - 1);
static_assert(tt_win_id(1) == 8 && tt_linux_id(8) == 1 && tt_linux_id(11) == 1 && tt_linux_id(tt_win_id(0x400000)) == 0x400000 && tt_linux_id(~0u) > 0x400000);
static_assert(!tt_win_id(0) && !tt_linux_id(0));
