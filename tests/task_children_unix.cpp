/* src/util/task_children.h: no living thread is missing while others end (steam.cpp waits for the game with it).
 * A host program, no Titania process: the threads that end must stand in front of the others in the kernel's list. */
#include "util/task_children.h"
#include <pthread.h>
#include <time.h>
#include <sys/syscall.h>

static int go, quit, up;
struct thr { pthread_t t; int tid; bool ends; };
static void *body(void *p)
{
    thr *t = (thr *)p;
    __atomic_store_n(&t->tid, (int)syscall(SYS_gettid), __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&up, 1, __ATOMIC_SEQ_CST);
    while (!__atomic_load_n(t->ends ? &go : &quit, __ATOMIC_SEQ_CST)) usleep(t->ends ? 50 : 500);
    return nullptr;
}
int main()
{
    int once = 0, both = 0, n = 0, agreed = 0;
    timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    do {
        go = quit = up = 0;
        thr t[24];
        for (int i = 0; i < 24; i++) { t[i].ends = i < 16; if (pthread_create(&t[i].t, nullptr, body, &t[i])) return 2; }
        while (__atomic_load_n(&up, __ATOMIC_SEQ_CST) < 24) usleep(10);
        __atomic_store_n(&go, 1, __ATOMIC_SEQ_CST);
        auto missing = [&](const std::string &s) {
            for (const thr &x : t) if (!x.ends && ("\n" + s).find("\n" + std::to_string(x.tid) + ":") == std::string::npos) return 1;
            return 0;
        };
        std::string s;
        for (int i = 0; i < 20; i++, n++) {
            if (tt_task_children_once(s)) once += missing(s);
            if (tt_task_children(s)) { agreed++; both += missing(s); }
        }
        __atomic_store_n(&quit, 1, __ATOMIC_SEQ_CST);
        for (thr &x : t) pthread_join(x.t, nullptr);
        clock_gettime(CLOCK_MONOTONIC, &b);
    } while (b.tv_sec - a.tv_sec < 1);
    printf("a living thread missing: %d of %d single readings, %d of %d that agreed twice\n", once, n, both, agreed);
    if (both || agreed < 10) { puts("FAIL"); return 1; }
    puts("TASK_CHILDREN OK");
    return 0;
}
