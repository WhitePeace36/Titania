/* What a walk through Titania's own frames (tt_host_ctx_caller, seh_host_unwind.cpp) says about them to seh.cpp. */
#pragma once
#include "titania.h"
struct tt_host_walk_note {
    uintptr_t at;       /* in: an address on the stack */
    uintptr_t at_ret;   /* the return address of the frame that holds it; 0: not met */
    uintptr_t eh_sp;    /* the stack pointer of the innermost call of a handler, filter or funclet of the program; 0: none */
};
bool tt_host_ctx_caller(const CONTEXT *captured, CONTEXT *out, tt_host_walk_note *note);
