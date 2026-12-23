/* Frame times and hitches in the log (frame_trace.cpp). Nothing here runs unless tt_frame_trace is set: the timed
 * functions are put in the place of the plain ones when a program asks for them, so there is no test on a hot path. */
#pragma once

enum tt_frame_cause {
    TT_FRAME_ACQUIRE, TT_FRAME_PRESENT, TT_FRAME_PIPELINE, TT_FRAME_SUBMIT, TT_FRAME_FENCE, TT_FRAME_MEMORY,
    TT_FRAME_WAIT,   /* the presenting thread's sleeps and waits for other threads */
    TT_FRAME_CAUSES
};

extern int tt_frame_trace;       /* TITANIA_DEBUG, or TITANIA_FRAME_TRACE=1 alone; set before the first thread */
void tt_frame_trace_init(void);  /* after tt_debug is set */
/* the timed version of a Vulkan command's thunk (WINAPI), of a host GL function, of eglSwapBuffers; or `fn` itself */
void *tt_frame_vk(const char *name, void *fn);
void *tt_frame_gl(const char *name, void *fn);
/* syscall(2) for a futex wait of a program's thread. A pointer: the timed version costs the plain one nothing */
extern long (*tt_wait_syscall)(long nr, ...);
