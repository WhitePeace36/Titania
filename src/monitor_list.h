#pragma once
/* The monitors as their readers see them (wayland.cpp): one load tells which list is the current one, nothing is written, and
 * a list does not change as long as it is the current one. tt_wl_monitor() and tt_wl_monitor_count() (user.h) read from it. */
#include "user.h"

WINAPI uint32_t tt_wl_monitor_gen(void);   /* another number with every new list */
extern "C" WINAPI tt_monitor *tt_wl_monitor_ms(int i);
void tt_wl_monitor_emulate(int i, int w, int h, int bpp);   /* ChangeDisplaySettings: monitor i has this mode now, 0: its own */

/* what f() works out from several looks at the monitors, all of them at one list: a change in between runs f again */
template <class F> auto tt_one_monitor_list(F f)
{
    for (;;) {
        uint32_t gen = tt_wl_monitor_gen();
        auto r = f();
        if (tt_wl_monitor_gen() == gen) return r;
    }
}
