/*
 * "Requests are being completed": a thread took requests off an object's list and completes them (OVERLAPPED, event, port)
 * without the object's lock. Whoever comes next (CancelIoEx, CloseHandle, the end of a thread) waits until it is through:
 * the program may free or reuse the OVERLAPPED then.
 *
 *   begin   under the lock, as the requests leave the list
 *   end     under the lock, once they are complete; on the same thread
 *   wait    under the lock: until none is under way
 *
 * From begin to end the thread cannot be stopped: SuspendThread and TerminateThread take effect after end, as on Windows,
 * where the kernel does this part (bug: a stopped thread held up every other cancel, a terminated one for good). So nothing
 * in between may call the program or wait for it, and its memory is touched with tt_poke & co. only (a fault is fatal there).
 * The program is also called by what goes through a hookable ntdll function: kernel32's CreateThread (tt_thread_create_internal
 * instead), CloseHandle (tt_handle_close) and file functions. An exception caught in its hook leaves the region's count wrong.
 * An operation that runs the program's code needs util/io_threads.h instead.
 */
#ifndef TT_COMPLETING_H
#define TT_COMPLETING_H

#include "titania.h"
#include "io_threads.h"
#include "plain_lock.h"
#include "unwind_undo.h"


struct tt_completing {
    uint32_t under_way = 0, waiters = 0;
    pthread_mutex_t *wait_m = nullptr;

    static void undo_waiter(void *arg)
    {
        auto *self = static_cast<tt_completing *>(arg);
        if (!self) return;
        pthread_mutex_t *m = __atomic_load_n(&self->wait_m, __ATOMIC_ACQUIRE);
        if (!m) return;
        tt::PlainLock l(*m);
        if (self->waiters) self->waiters--;
    }

    void begin() { tt_nosuspend_enter(); under_way++; }
    void end(pthread_cond_t *c)
    {
        if (--under_way == 0 && waiters) pthread_cond_broadcast(c);
        tt_nosuspend_leave();
    }
    WINAPI __attribute__((noinline, cold)) void wait_slow(pthread_cond_t *c, pthread_mutex_t *m)
    {
        while (under_way && !tt_process_only_exiter()) {
            pthread_mutex_unlock(m);
            {
                tt::UnwindUndo u(nullptr, undo_waiter, /*at_end=*/true);
                pthread_mutex_lock(m);
                if (under_way && !tt_process_only_exiter()) {
                    __atomic_store_n(&wait_m, m, __ATOMIC_RELEASE);
                    waiters++;
                    u.held(this);
                    while (under_way && !tt_process_only_exiter()) tt_cond_wait_look(c, m);
                    waiters--;
                    u.end();
                }
                pthread_mutex_unlock(m);
            }
            pthread_mutex_lock(m);
        }
    }
    __attribute__((always_inline)) void wait(pthread_cond_t *c, pthread_mutex_t *m)
    {
        if (__builtin_expect(under_way != 0, 0)) wait_slow(c, m);
    }
};

#endif
