/* A thread that waits for another one which can be calling the program must handle the messages sent to its windows
 * meanwhile: the program's callback may be sending one, and neither would go on. */
#pragma once
#include "titania.h"

#define TT_SENT_MSG_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })

namespace tt {

/* a thread without a message queue has no window: nobody can be sending to it */
static inline bool can_get_sent_messages()
{
    return tt_thread_has_teb() && tt_current() && __atomic_load_n(&tt_current()->msgq, __ATOMIC_ACQUIRE);
}
/* the messages other threads sent to this one; none while a region lock is held (they run the program's code) */
static inline void answer_sent_messages()
{
    if (tt_nosuspend || !can_get_sent_messages()) return;
    auto peek = (BOOL (WINAPI *)(void *, HWND, UINT, UINT, UINT))TT_SENT_MSG_CACHED_BUILTIN_("user32", "PeekMessageW");
    uint64_t msg[8];
    if (peek) peek(msg, nullptr, 0, 0, 0x0040u << 16 /* PM_NOREMOVE | PM_QS_SENDMESSAGE */);
}
/* one turn of a wait on `c`, at most `ms` long; `m` is held once. The program can have run: check everything again.
 * INFINITE_MS: only for a `c` that every change signals; a thread without a window then sleeps until it is. */
constexpr DWORD INFINITE_MS = 0xFFFFFFFFu;
static inline void cond_wait_answering(pthread_cond_t *c, pthread_mutex_t *m, DWORD ms = 10)
{
    if (ms == INFINITE_MS && !can_get_sent_messages()) { pthread_cond_wait(c, m); return; }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_nsec += (long)(ms < 10 ? ms : 10) * 1000000;
    if (ts.tv_nsec >= 1000000000) { ts.tv_sec++; ts.tv_nsec -= 1000000000; }
    if (pthread_cond_clockwait(c, m, CLOCK_MONOTONIC, &ts) == 0) return;
    pthread_mutex_unlock(m);
    answer_sent_messages();
    pthread_mutex_lock(m);
}

}

#undef TT_SENT_MSG_CACHED_BUILTIN_
