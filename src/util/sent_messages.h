/* A thread that waits for another one which can be calling the program must handle the messages sent to its windows
 * meanwhile: the program's callback may be sending one, and neither would go on. */
#pragma once
#include "titania.h"

namespace tt {

/* the messages other threads sent to this one; none while a region lock is held (they run the program's code) */
static inline void answer_sent_messages()
{
    if (tt_nosuspend) return;
    static const auto peek = (BOOL (WINAPI *)(void *, HWND, UINT, UINT, UINT))tt_builtin_lookup("user32", "PeekMessageW");
    uint64_t msg[8];
    if (peek) peek(msg, nullptr, 0, 0, 0x0040u << 16 /* PM_NOREMOVE | PM_QS_SENDMESSAGE */);
}
/* one turn of a wait on `c`, at most `ms` long; `m` is held once. The program can have run: check everything again. */
static inline void cond_wait_answering(pthread_cond_t *c, pthread_mutex_t *m, DWORD ms = 10)
{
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
