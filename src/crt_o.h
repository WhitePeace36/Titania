/* crt_o.h: the state of ucrtbase.dll's "_o_" names. They are the plain functions with an errno and invalid parameter handlers of their own
 * (Win11 26100: sweep406 set.* and calls.*, sweep420 o.*). */
#pragma once
#include <stdint.h>

/* frame: of the "_o_" call that is running, 0: none; while it runs the thread's errno holds the "_o_" one and other the plain one, else the
 * other way round. handler: the thread-local one */
struct tt_crt_o_state { uintptr_t frame; int other; void *handler; };
extern "C" __attribute__((visibility("hidden"))) __thread tt_crt_o_state tt_crt_o __attribute__((tls_model("local-exec")));
extern "C" __attribute__((visibility("hidden"))) void *tt_crt_o_handler;      /* the one of all threads */
/* (what leaves an "_o_" call early is reported: tt_crt_o_unwind; the program's own code runs in a tt_crt_o_pause) */
static inline bool tt_crt_in_o(void) { return tt_crt_o.frame > (uintptr_t)__builtin_frame_address(0); }

/* what "_o_" + name of ucrtbase.dll leads to; fn: its body, the first one given stays. NULL: there is no such export (crt_o.cpp) */
extern "C" void *tt_crt_o_fn(const char *name, void *fn);
/* an unwind to sp: an "_o_" call whose frame it leaves is over (seh.cpp, seh32.cpp) */
extern "C" void tt_crt_o_unwind(uintptr_t sp, bool (*left)(uintptr_t, uintptr_t));

/* the program's code runs in an "_o_" call: it sees both errnos in their places, and may leave the call with a jump */
class tt_crt_o_pause {
    uintptr_t frame_;
public:
    tt_crt_o_pause();
    ~tt_crt_o_pause();
};
