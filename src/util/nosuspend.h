/* A region in which SuspendThread and TerminateThread do not stop the thread: they take effect at its end. For what is done whole or
 * not at all because another thread waits for it. Nothing in it may call the program, wait for it or touch its memory unprobed.
 * leave() ends it early (no destructor runs when the program jumps out of a callback, so leave before the call). */
#pragma once
#include "titania.h"

namespace tt {
class NoSuspend {
    bool on_ = true;
public:
    NoSuspend() { tt_nosuspend_enter(); }
    ~NoSuspend() { if (on_) tt_nosuspend_leave(); }
    void leave() { on_ = false; tt_nosuspend_leave(); }
    NoSuspend(const NoSuspend &) = delete;
    NoSuspend &operator=(const NoSuspend &) = delete;
};
}
