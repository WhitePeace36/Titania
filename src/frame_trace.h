/* Frame times and hitches in the log (frame_trace.cpp). Nothing here runs unless tt_frame_trace is set: the timed
 * functions are put in the place of the plain ones when a program asks for them, so there is no test on a hot path. */
#pragma once

enum tt_frame_cause {
    TT_FRAME_ACQUIRE, TT_FRAME_PIPELINE, TT_FRAME_SUBMIT, TT_FRAME_FENCE,
    TT_FRAME_SHOWN,   /* vkWaitForPresent: until the compositor has shown a frame (VKD3D-Proton holds the game back with it) */
    TT_FRAME_MEMORY,
    /* counted for the presenting thread only */
    TT_FRAME_PRESENT,
    TT_FRAME_LOG,    /* writing these lines */
    TT_FRAME_WAIT,   /* its sleeps and waits for other threads */
    TT_FRAME_CAUSES
};

/* calls that can stall a game, counted for the summary */
enum tt_frame_call { TT_CALL_ALLOC, TT_CALL_FREE, TT_CALL_PROTECT, TT_CALL_OPEN, TT_CALL_OPEN_FAILED, TT_CALL_THREAD, TT_CALL_EXCEPTION, TT_CALLS };

extern __attribute__((visibility("hidden"))) int tt_frame_trace;       /* TITANIA_DEBUG, or TITANIA_FRAME_TRACE=1 alone; set before the first thread */
extern __attribute__((visibility("hidden"))) int tt_trace_gate;        /* tt_debug, tt_frame_trace or tt_trace_syscalls: one test where a path both logs and counts */
extern __attribute__((visibility("hidden"))) int tt_frame_late_active; /* non-zero only while watch() is sampling a late or usual frame */
struct alignas(64) tt_frame_call_count { uint32_t n; };
extern __attribute__((visibility("hidden"))) tt_frame_call_count tt_frame_call_counts[TT_CALLS];
void tt_frame_trace_init(void);  /* after tt_debug is set */
void tt_frame_count_exception(void);
static inline void tt_frame_count(tt_frame_call what)   /* only with tt_frame_trace set, or behind tt_trace_gate */
{
    if (what == TT_CALL_EXCEPTION) { tt_frame_count_exception(); return; }
    __atomic_fetch_add(&tt_frame_call_counts[what].n, 1u, __ATOMIC_RELAXED);
}
WINAPI void tt_frame_zero_sleep(void);            /* the same: a sleep of no time */
/* the timed version of a Vulkan command's thunk (WINAPI), of a host GL function, of eglSwapBuffers; or `fn` itself */
void *tt_frame_vk(const char *name, void *fn);
void *tt_frame_gl(const char *name, void *fn);
/* syscall(2) for a futex wait of a program's thread. A pointer: the timed version costs the plain one nothing */
extern long (*tt_wait_syscall)(long nr, ...);
extern long (*tt_present_wait_syscall)(long nr, ...);   /* the same for a present's wait for the compositor */
extern long (*tt_wake_syscall)(long nr, ...);           /* and for a futex wake: who woke whom */
const char *tt_waited_for(const void *word);   /* sync.cpp: what the calling thread waits for on this futex word, "" (time or a wake), or NULL */
/* tt_virtual_alloc for a program's call; counted while tracing, in the same way */
extern void *(*tt_virtual_alloc_call)(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err);
