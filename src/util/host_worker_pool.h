/*
 * Shared bounded-idle reusable host worker pool for TEB-less blocking readers
 * (e.g. MSHTML XHR/XDR and MSXML IXMLHTTPRequest response readers).
 * Eliminates per-request default-stack pthread_create/detach churn while keeping
 * concurrency unbounded for simultaneous long-polling requests, explicit 128 KiB
 * stacks, OOM-safe submission, ExitProcess exit, and fork-child reset.
 */
#pragma once
#include "titania.h"
#include "nosuspend.h"
#include "try_alloc.h"
#include "sysv_lock.h"
#include <atomic>
#include <errno.h>
#include <new>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <vector>

extern bool tt_process_in_exit_process(void);

namespace tt {

struct HostWorkerPool {
    struct Task {
        void (*fn)(void *);
        void *arg;
    };
    static constexpr int MAX_IDLE = 16;
    static constexpr int IDLE_SEC = 30;
    size_t stack_bytes;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cv = PTHREAD_COND_INITIALIZER;
    std::vector<Task> q;
    size_t q_head = 0;
    int idle = 0, claimed = 0;

    bool q_empty_locked() const noexcept { return q_head >= q.size(); }

    explicit HostWorkerPool(size_t stack_sz = 128u << 10) : stack_bytes(stack_sz) {}

    static void *worker_main(void *arg)
    {
        auto *p = static_cast<HostWorkerPool *>(arg);
        for (;;) {
            Task t{ nullptr, nullptr };
            pthread_mutex_lock(&p->mu);
            struct timespec ts{};
            bool have_ts = false;
            while (p->q_empty_locked()) {
                if (p->idle >= MAX_IDLE || tt_process_in_exit_process()) {
                    pthread_mutex_unlock(&p->mu);
                    return nullptr;
                }
                if (!have_ts) {
                    clock_gettime(CLOCK_MONOTONIC, &ts);
                    ts.tv_sec += IDLE_SEC;
                    have_ts = true;
                }
                p->idle++;
                int rc = pthread_cond_clockwait(&p->cv, &p->mu, CLOCK_MONOTONIC, &ts);
                if (p->claimed > 0) p->claimed--; else p->idle--;
                if ((rc == ETIMEDOUT || tt_process_in_exit_process()) && p->q_empty_locked()) {
                    pthread_mutex_unlock(&p->mu);
                    return nullptr;
                }
            }
            t = p->q[p->q_head++];
            if (p->q_head >= p->q.size()) {
                p->q.clear();
                p->q_head = 0;
            } else if (p->q_head >= 64u && p->q_head * 2u >= p->q.size()) {
                p->q.erase(p->q.begin(), p->q.begin() + (ptrdiff_t)p->q_head);
                p->q_head = 0;
            }
            pthread_mutex_unlock(&p->mu);
            if (t.fn) t.fn(t.arg);
        }
    }

    bool submit(void (*fn)(void *), void *arg)
    {
        if (!fn) return false;
        tt::NoStop ns;
        {
            tt::SysvScopedLock lk(mu);
            if (!tt::try_vec_grow(q, q.size() + 1u)) return false;
            q.push_back({ fn, arg });
            if (idle > 0) {
                idle--;
                claimed++;
                pthread_cond_signal(&cv);
                return true;
            }
        }

        pthread_t th{};
        pthread_attr_t a;
        pthread_attr_init(&a);
        size_t sz = stack_bytes;
        long pmin = sysconf(_SC_THREAD_STACK_MIN);
        if (pmin > 0 && sz < (size_t)pmin) sz = (size_t)pmin;
        pthread_attr_setstacksize(&a, sz);
        pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
        sigset_t all, prev;
        sigfillset(&all);
        sigdelset(&all, SIGSEGV);
        sigdelset(&all, SIGBUS);
        sigdelset(&all, SIGFPE);
        sigdelset(&all, SIGILL);
        sigdelset(&all, SIGABRT);
        pthread_sigmask(SIG_SETMASK, &all, &prev);
        int e = pthread_create(&th, &a, worker_main, this);
        pthread_sigmask(SIG_SETMASK, &prev, nullptr);
        pthread_attr_destroy(&a);
        if (!e) return true;

        tt::SysvScopedLock lk(mu);
        for (size_t i = q.size(); i > q_head; ) {
            --i;
            if (q[i].fn == fn && q[i].arg == arg) {
                q.erase(q.begin() + (ptrdiff_t)i);
                if (q_head >= q.size()) { q.clear(); q_head = 0; }
                return false;
            }
        }
        return true;
    }
};

inline HostWorkerPool *shared_http_reader_pool()
{
    static std::atomic<HostWorkerPool *> g_pool{ nullptr };
    static pthread_mutex_t g_init_mu = PTHREAD_MUTEX_INITIALIZER;
    static pthread_once_t g_fork_once = PTHREAD_ONCE_INIT;
    HostWorkerPool *p = g_pool.load(std::memory_order_acquire);
    if (__builtin_expect(p != nullptr, 1)) return p;
    pthread_once(&g_fork_once, [] {
        pthread_atfork(nullptr, nullptr, [] {
            g_pool.store(nullptr, std::memory_order_relaxed);
            pthread_mutex_init(&g_init_mu, nullptr);
        });
    });
    tt::SysvScopedLock lk(g_init_mu);
    p = g_pool.load(std::memory_order_relaxed);
    if (!p) {
        p = new (std::nothrow) HostWorkerPool(128u << 10);
        if (p) g_pool.store(p, std::memory_order_release);
    }
    return p;
}

inline bool http_reader_pool_submit(void (*fn)(void *), void *arg)
{
    HostWorkerPool *p = shared_http_reader_pool();
    return p && p->submit(fn, arg);
}

} // namespace tt
