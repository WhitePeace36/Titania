/* dcomp.cpp's animator: a thread that composes the targets in which something moves, once per frame of the clock
 * GetFrameStatistics shows. It is there only while a value moves (or will): started by the Commit or Present that
 * composed an animation, gone with the last one. It sleeps while all of them wait: for a time to come, or for their
 * window to be restored or shown.
 *
 * Which thread may compose? A compose uses the content device's immediate context, which belongs to the program's
 * rendering thread. On Windows DWM composes in another process, so a program may animate and never call us again,
 * or draw at any moment: there is no thread of the program to borrow. Hence a thread of our own, made safe by
 * D3D11's own means: with ID3D11Multithread protection on, every context call takes the device's lock, and
 * Enter/Leave hold it over a whole compose, which leaves the program's pipeline state as it was (an occlusion or
 * pipeline statistics query the program has open counts our quads, though: D3D11 has no way to pause one).
 * - Who turns it on: the Commit or Present that composes the first animated frame. It uses the context itself just
 *   then, so the program has no other thread in it (or has the protection on already): nobody misses the change.
 *   It stays on (another Enter may be open when the animation ends) and costs a lock without contention per call.
 *   Not covered: a program that calls Enter without protection, which does nothing, and has one open around that Commit.
 *   Its Leave then counts, and may let go of the context while the animator has it.
 * - A device made D3D11_CREATE_DEVICE_SINGLETHREADED promised one thread for everything, reference counts
 *   included, and has no such lock: no animator. Nor while the program has turned the protection off again (not covered:
 *   the rest of the frame the animator is in just then). Such animations show the value of the moment at every Commit
 *   and Present of the program.
 * - Locks (Ctx): the context first, then dcomp's lock, which the animator only tries: it never waits for one while it
 *   holds the other. It presents with the context still entered: a program thread that presents inside Enter/Leave can
 *   then never meet a present of the animator's that waits for the context. Its own waits stay outside the context: for
 *   a frame the GPU finished (the chain's frame-latency waitable object, two frames queued), and with a third buffer
 *   for one to draw into, so a GPU-bound program's threads do not wait on its present. Nobody leaves work to it. */
enum { DEV_GetCreationFlags = 38 };
bool animator_runs;
uint64_t animator_turns;      /* test hook */
uint32_t animator_calls;      /* a futex, and not a condition variable: window code calls without our lock */
bool animator_sleeps;         /* it is (about to be) in the futex wait: only then a wake-up needs the syscall */
/* after a change the animator must see. No lost wake-up: it reads the count before it looks at the targets and windows,
 * so a change it missed has its add after that read. That add is either before its store of animator_sleeps (seq_cst
 * order), and the futex wait finds the count changed, or after it, and the load below sees the flag. */
void wake_animator()
{
    if (!__atomic_load_n(&animator_runs, __ATOMIC_SEQ_CST)) return;
    __atomic_add_fetch(&animator_calls, 1, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&animator_sleeps, __ATOMIC_SEQ_CST)) tt_futex_wake(&animator_calls, 1);
}
/* Under lock: decide whether animate needs off-lock COM queries (DEV_GetCreationFlags / MT protection).
 * Fast path when adev matches and t->may == YES: wakes animator directly under lock with zero guest COM calls. */
bool animate_need_locked(Target *t, ComNode *dev_node, const Ctx &c, AnimateNeed *need)
{
    void *dev = com_ptr(dev_node);
    if (com_ptr(t->adev) != dev) {
        need->flags = true;
        need->check_prot = !c.in;
        need->enable_prot = true;
        return true;
    }
    if (t->may == Target::ASK) {
        need->check_prot = !c.in;
        need->enable_prot = true;
        return true;
    }
    if (t->may == Target::OFF) {
        need->check_prot = !c.in;
        need->enable_prot = false;
        return true;
    }
    if (t->may == Target::YES) {
        if (animator_runs) wake_animator();
        else __atomic_store_n(&animator_wanted, true, __ATOMIC_RELAXED);
    }
    return false;
}
/* Under lock, after off-lock COM queries in compose(): commit adev/may and wake animator without any guest COM calls. */
void animate_commit_locked(Target *t, ComNode *dev_node, const Ctx &c, bool probed_flags, bool single, bool is_prot, ComNode **old_adev)
{
    void *dev = com_ptr(dev_node);
    if (com_ptr(t->adev) != dev) {
        if (!probed_flags) return;   /* another thread switched adev meanwhile; next compose re-probes */
        *old_adev = t->adev;
        t->adev = com_pin(dev_node);
        t->may = single || !c.mt ? Target::NEVER : Target::ASK;
        if (t->may == Target::NEVER) TT_TRACE("dcomp: target %p: a single-threaded D3D11 device: animations move at the program's commits and presents only\n", (void *)t);
    }
    if (t->may == Target::ASK || (t->may == Target::OFF && is_prot)) {
        if (is_prot) {
            t->may = Target::YES;
            /* its thread may release the last reference after the program let go of d3d11.dll */
            __atomic_store_n(&pin_wanted, *(void **)c.ctx, __ATOMIC_RELAXED);
            __atomic_store_n(&animator_wanted, true, __ATOMIC_RELAXED);
        }
    }
    if (t->may != Target::YES) return;
    if (animator_runs) wake_animator();
    else __atomic_store_n(&animator_wanted, true, __ATOMIC_RELAXED);
}
/* whether t's window can show anything (shown, not minimized, a client area); *gone: never again. show_window and
 * send_size_move wake the animator when that changes */
bool has_size(Target *t, bool *gone)
{
    tt_window *w = tt_window_get(t->hwnd);
    *gone = !w || w->destroyed;
    if (*gone || w->client.right <= w->client.left || w->client.bottom <= w->client.top) return false;
    for (int i = 0; w && i < 64; i++, w = tt_window_get(w->parent)) if (w->minimized || !w->visible) return false;
    return true;
}
/* t (held) has a chain from before the animator: it is replaced by the animator's here (target_chain), outside the
 * program's context, where destroying a swapchain may wait for the GPU and making one a Vulkan swapchain (D3D11 makes
 * them without the context). Busy meanwhile, as if presenting: no other thread composes, so no second swapchain on the
 * window, and nobody else touches its fields; but a thread that would compose leaves that to the animator (pending)
 * instead of waiting. false: the old chain is still there (another thread composes now: next time).
 * Trade-offs: the program's presents during the switch (once per window, up to ~100 ms under GPU load) merge into one
 * frame; a GPU-bound program that presents this target nearly all the time can put the switch off indefinitely, and
 * the animation then moves at the program's present rate, as without an animator. Switching on the program's thread
 * instead would cost that thread one Present of the old chain's teardown (30-114 ms measured under GPU load). */
bool animator_switch(Target *t)
{
    void *o[3] = {};
    ComNode *dev = NULL;
    UINT cw, ch;
    tt::UnwindUndo pres_u((void *)nullptr, target_drop_presenting, true);
    {
        SysvLock l;
        if (t->may != Target::YES || !t->chain || t->waitable || t->dead || !client_size(t, &cw, &ch)) return true;
        if (t->presenting || t->claims) return false;
        o[0] = t->rtv; o[1] = t->bb; o[2] = t->chain;
        t->rtv = t->bb = t->chain = NULL;   /* (chain_dev stays for the pipe) */
        dev = com_pin(t->chain_dev);
        t->presenting = t->by_animator = t->switching = true;
        pres_u.held(t);
    }
    tt::UnwindUndo dev_u(dev, com_unpin_cb);
    tt::UnwindUndo o2_u(o[2], d11_rel_unwind), o1_u(o[1], d11_rel_unwind), o0_u(o[0], d11_rel_unwind);
    int64_t t0 = tt_debug ? (int64_t)tt_qpc_100ns() : 0;
    tt::UnwindUndo keep_u((void *)(uintptr_t)1, [](void *) { tt_vk_keep_child(NULL); });
    tt_vk_keep_child(t->hwnd);
    o0_u.end(); rel(o[0]);
    o1_u.end(); rel(o[1]);
    o2_u.end(); rel(o[2]);
    int64_t t1 = tt_debug ? (int64_t)tt_qpc_100ns() : 0;
    HANDLE latency = NULL;
    void *chain = new_chain(t, com_ptr(dev), cw, ch, true, t->alpha, &latency);   /* (else the next compose tries, in the context) */
    keep_u.end();
    tt_vk_keep_child(NULL);
    TT_TRACE("dcomp: window %p: the old swapchain went in %.1f ms (frames on the GPU), the animator's came in %.1f ms\n", t->hwnd, (t1 - t0) / 1e4, ((int64_t)tt_qpc_100ns() - t1) / 1e4);
    {
        SysvLock l;
        if (chain && !t->dead && com_ptr(t->chain_dev) == com_ptr(dev)) { t->chain = chain; t->latency = latency; t->waitable = true; t->cw = cw; t->ch = ch; chain = NULL; latency = NULL; }
    }
    tt::UnwindUndo ch_u(chain, d11_rel_unwind);
    if (latency) k32_close(latency);
    ch_u.end(); rel(chain);
    dev_u.end(); com_unpin(dev);
    {
        SysvLock l;
        t->presenting = t->by_animator = t->switching = false;   /* (a compose left meanwhile: pending, done by animator_show next) */
        pres_u.held(nullptr);
        wake_idle();
    }
    return true;
}
}
extern bool tt_process_is_shutting_down(void);
namespace {
struct AnimatorWaitHandle {
    HANDLE h;
    tt_object *obj = NULL;
    AnimatorWaitHandle *next = NULL;
};
constexpr unsigned ANIM_WAIT_POOL_CAP = 64;
AnimatorWaitHandle *g_anim_wait_pool[ANIM_WAIT_POOL_CAP];
int32_t g_anim_wait_pool_n = 0;
uint32_t g_anim_wait_pool_hint = 0;
AnimatorWaitHandle *anim_wait_pool_try_pop()
{
    if (__atomic_load_n(&g_anim_wait_pool_n, __ATOMIC_ACQUIRE) <= 0) return NULL;
    unsigned start = __atomic_load_n(&g_anim_wait_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < ANIM_WAIT_POOL_CAP; i++) {
        unsigned idx = (start + i) & (ANIM_WAIT_POOL_CAP - 1u);
        if (!__atomic_load_n(&g_anim_wait_pool[idx], __ATOMIC_RELAXED)) continue;
        tt::NoStop ns;
        if (AnimatorWaitHandle *w = __atomic_exchange_n(&g_anim_wait_pool[idx], (AnimatorWaitHandle *)NULL, __ATOMIC_ACQ_REL)) {
            __atomic_sub_fetch(&g_anim_wait_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_anim_wait_pool_hint, idx, __ATOMIC_RELAXED);
            return w;
        }
    }
    return NULL;
}
bool anim_wait_pool_try_push(AnimatorWaitHandle *w)
{
    if (!w || tt_process_is_shutting_down()) return false;
    if (__atomic_load_n(&g_anim_wait_pool_n, __ATOMIC_RELAXED) >= (int32_t)ANIM_WAIT_POOL_CAP) return false;
    w->h = NULL;
    w->obj = NULL;
    w->next = NULL;
    unsigned start = __atomic_load_n(&g_anim_wait_pool_hint, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < ANIM_WAIT_POOL_CAP; i++) {
        unsigned idx = (start + i) & (ANIM_WAIT_POOL_CAP - 1u);
        if (__atomic_load_n(&g_anim_wait_pool[idx], __ATOMIC_RELAXED) != NULL) continue;
        AnimatorWaitHandle *exp = NULL;
        tt::NoStop ns;
        if (__atomic_compare_exchange_n(&g_anim_wait_pool[idx], &exp, w, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
            __atomic_add_fetch(&g_anim_wait_pool_n, 1, __ATOMIC_RELEASE);
            __atomic_store_n(&g_anim_wait_pool_hint, idx, __ATOMIC_RELAXED);
            return true;
        }
    }
    return false;
}
void anim_wait_recycle(AnimatorWaitHandle *w)
{
    if (!w) return;
    if (!anim_wait_pool_try_push(w)) delete w;
}
AnimatorWaitHandle *retired_wait_handles = NULL;
void animator_drain_retired_waits();
TT_RETIRE_DRAIN_HOOK(g_dcomp_wait_drain_hook, animator_drain_retired_waits)
void animator_repush_waits(void *p)
{
    auto *list = static_cast<AnimatorWaitHandle *>(p);
    if (!list) return;
    AnimatorWaitHandle *tail = list;
    while (tail->next) tail = tail->next;
    AnimatorWaitHandle *head = __atomic_load_n(&retired_wait_handles, __ATOMIC_RELAXED);
    do { tail->next = head; }
    while (!__atomic_compare_exchange_n(&retired_wait_handles, &head, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dcomp_wait_drain_hook);
}
void animator_drain_retired_waits()
{
    if (__builtin_expect(__atomic_load_n(&retired_wait_handles, __ATOMIC_ACQUIRE) == NULL, 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_dcomp_wait_drain_hook);
        return;
    }
    tt::UnwindUndo repush_u(nullptr, animator_repush_waits, /*at_end=*/true);
    AnimatorWaitHandle *list = NULL;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&retired_wait_handles, (AnimatorWaitHandle *)NULL, __ATOMIC_ACQ_REL);
        repush_u.held(list);
    }
    while (list) {
        AnimatorWaitHandle *cur = list;
        if (HANDLE h = cur->h) {
            tt_object *obj = cur->obj;
            cur->h = NULL;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (obj) tt_handle_close_if(h, obj);
        }
        if (tt_object *obj = cur->obj) {
            cur->obj = NULL;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_object_release(obj);
        }
        {
            tt::NoStop ns;
            list = cur->next;
            cur->next = NULL;
            repush_u.held(list);
        }
        anim_wait_recycle(cur);
    }
    repush_u.end();
}
/* at_end = true: strictly lock-free intrusive retire (no tt_handle_close/delete/ScopedLock). */
void animator_retire_wait(void *p)
{
    auto *w = static_cast<AnimatorWaitHandle *>(p);
    if (!w) return;
    AnimatorWaitHandle *head = __atomic_load_n(&retired_wait_handles, __ATOMIC_RELAXED);
    do { w->next = head; }
    while (!__atomic_compare_exchange_n(&retired_wait_handles, &head, w, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_dcomp_wait_drain_hook);
}
}
extern bool tt_duplicate_handle_ref(HANDLE, HANDLE, HANDLE, HANDLE *, DWORD, BOOL, DWORD, tt::Ref *);
namespace {
/* the frame at time frame for t (held), unless somebody composed it already; dev_node: the device the animator may use for it */
void animator_show(Target *t, ComNode *dev_node, int64_t frame, int64_t period)
{
    animator_drain_retired_waits();
    void *chain = NULL;
    ComNode *other = NULL;
    if (!animator_switch(t)) return;   /* (not on the old chain: its present in the context would wait for the GPU) */
    /* its last frames still on the GPU (a program that keeps it busy): wait for one before the context is entered, not
     * in the Present inside it, where the program's threads would wait as well; first for those of program threads that
     * could not take theirs. Not this frame after two refreshes. */
    HANDLE self = (HANDLE)(intptr_t)-1, wait = NULL;
    AnimatorWaitHandle *wh = NULL;
    tt::UnwindUndo wait_u((void *)nullptr, animator_retire_wait, /*at_end=*/true);
    {
        SysvLock l;
        if (t->latency && !t->dead) {
            {
                tt::NoStop ns;
                wh = anim_wait_pool_try_pop();
                if (!wh) wh = new (std::nothrow) AnimatorWaitHandle{ NULL, NULL, NULL };
                if (wh) {
                    wh->h = NULL;
                    wh->obj = NULL;
                    wh->next = NULL;
                    wait_u.held(wh);
                }
            }
            if (wh) {
                tt::Ref wait_ref;
                if (tt_duplicate_handle_ref(self, t->latency, self, &wait, 0, FALSE, 2 /* DUPLICATE_SAME_ACCESS */, &wait_ref) && wait_ref) {
                    tt::NoStop ns;
                    wh->h = wait;
                    wh->obj = wait_ref.release();
                } else {
                    wait = NULL;
                    AnimatorWaitHandle *drop = NULL;
                    bool pushed = false;
                    {
                        tt::NoStop ns;
                        drop = wh;
                        wh = NULL;
                        wait_u.held(nullptr);
                        pushed = anim_wait_pool_try_push(drop);
                    }
                    if (!pushed) delete drop;
                }
            }
        }
    }
    auto close_wait = [&]() {
        tt_nosuspend_enter();
        wait_u.end();
        AnimatorWaitHandle *w = wh;
        wh = NULL;
        if (w) animator_retire_wait(w);
        tt_nosuspend_leave();
        animator_drain_retired_waits();
    };
    if (wait) {
        int64_t until = (int64_t)tt_monotonic_100ns() + std::max<int64_t>(100000, period * 2);
        for (bool own = false; !own;) {
            own = __atomic_load_n(&t->debt, __ATOMIC_RELAXED) <= 0;
            int64_t left = until - (int64_t)tt_monotonic_100ns();
            if (left < 0 || k32_wait(wait, (DWORD)(left / 10000)) != 0) {
                close_wait();
                return;
            }
            if (!own) __atomic_sub_fetch(&t->debt, 1, __ATOMIC_RELAXED);
        }
    }
    tt::UnwindUndo pres_u((void *)nullptr, target_drop_presenting, true);
    ChainGuard chain_u;
    tt::UnwindUndo other_u((void *)nullptr, com_unpin_cb);
    for (int i = 0; i < 10; i++) {   /* (not then: the program composes all the time, and those frames are animated too) */
        if (i) usleep(200);
        Ctx c(com_ptr(dev_node));
        if (c.in && pthread_mutex_trylock(&lock)) continue;
        if (c.in) {
            bool driven = t->steady && t->presented > frame - period * 3 / 2;   /* the program's own presents show every frame: this one too, or it is ours next time */
            if (!t->dead && t->may == Target::YES && com_ptr(t->adev) == com_ptr(dev_node) && !t->presenting && !t->claims && (t->pending || (t->scene.next <= frame && t->frame < frame - period / 2 && !driven))) {
                t->pending = false;
                chain = compose_with(t, dev_node, c, &other, true, pres_u);
                if (chain) chain_u.held(chain);
                if (other) { other_u.held(other); t->may = Target::ASK; }   /* content of a device it was not let into: the program's next Commit or Present composes */
            }
            pthread_mutex_unlock(&lock);
            if (chain) present_chain(t, chain, 0);   /* (the vblank wait below paces) */
        }
        if (c.in) break;
        SysvLock l;
        if (t->may == Target::YES) t->may = Target::OFF;
        TT_TRACE("dcomp: target %p: the program turned multithread protection off: animations move at its commits and presents only\n", (void *)t);
        break;
    }
    if (wait) {
        if (!chain) k32_release_sem(wait, 1, NULL);   /* (no frame: the count back) */
        close_wait();
    }
    other_u.end(); com_unpin(other);
    chain_u.end(); rel(chain);
    if (!chain) return;
    SysvLock l;
    t->presenting = t->by_animator = false;
    pres_u.held(nullptr);
    wake_idle();
}
struct AnimatorDue { Target *t; ComNode *dev; };
struct AnimatorDueBatch {
    std::vector<AnimatorDue> v;
    TargetJunk junk;
};
/* at_end = true: strictly PlainLock-only (zero Lock, AppCall/COM Release, or delete). */
void animator_drop_due_end(void *p)
{
    if (!p) return;
    AnimatorDueBatch *b = static_cast<AnimatorDueBatch *>(p);
    tt::PlainLock l(lock);
    for (AnimatorDue &d : b->v) {
        if (d.t) {
            if (d.t->holds > 0) d.t->holds--;
            d.t = NULL;
        }
    }
    wake_idle();
}
void animator_drop_due_drain(AnimatorDueBatch *b)
{
    b->junk.release();
    while (!b->v.empty()) {
        ComNode *dev = NULL;
        {
            SysvLock l;
            if (!b->v.empty()) {
                dev = b->v.back().dev;
                b->v.back().dev = NULL;
            }
        }
        if (dev) com_unpin(dev);
        Target *del = NULL;
        {
            SysvLock l;
            if (!b->v.empty()) {
                Target *cur = b->v.back().t;
                b->v.back().t = NULL;
                b->v.pop_back();
                if (cur) del = cur->drop(&b->junk);
            }
        }
        delete del;
        b->junk.release();
    }
}
void animator_drop_due_seh(void *p)
{
    if (!p || tt_unwind_ending) return;
    AnimatorDueBatch *b = static_cast<AnimatorDueBatch *>(p);
    tt::UnwindUndo retry(b, animator_drop_due_seh);
    animator_drop_due_drain(b);
    retry.end();
    tt_nosuspend_enter();
    for (auto *e = tt_undos.top; e-- != tt_undos.e;)
        if (e->obj == b && e->undo == animator_drop_due_end) { e->obj = nullptr; break; }
    tt_nosuspend_leave();
    delete b;
}
WINAPI DWORD animator_main(void *)
{
    tt::UnwindUndo runs_u((void *)(uintptr_t)1, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        __atomic_store_n(&animator_sleeps, false, __ATOMIC_RELAXED);
        __atomic_store_n(&animator_runs, false, __ATOMIC_SEQ_CST);
    }, true);
    tt::UnwindUndo due_end((void *)nullptr, animator_drop_due_end, true);
    tt::UnwindUndo due_seh((void *)nullptr, animator_drop_due_seh, false);
    AnimatorDueBatch *due = NULL;
    pthread_mutex_lock(&lock);
    for (;;) {
        uint32_t calls = __atomic_load_n(&animator_calls, __ATOMIC_SEQ_CST);   /* before the look at the windows */
        animator_turns++;
        FrameStats st;
        core_stats(&st);
        int64_t next = never, period = std::max<int64_t>(st.next - st.last, 10000);
        bool hidden = false;
        for (Target *t : targets) {
            int64_t n = t->may != Target::YES ? never : t->pending ? 0 : t->scene.next;
            bool gone = false;
            if (n == never) continue;
            if (!has_size(t, &gone)) { hidden |= !gone; continue; }
            next = std::min(next, n);
            if (n <= st.next) {
                if (!due) due = new (std::nothrow) AnimatorDueBatch();
                if (!due || !tt::try_vec_grow(due->v, due->v.size() + 1)) break;
                if (due->v.empty()) { due_end.held(due); due_seh.held(due); }
                due->v.push_back({ t, com_pin(t->adev) });
                t->holds++;
            }
        }
        if (next == never && !hidden) break;
        pthread_mutex_unlock(&lock);
        if (!due || due->v.empty()) {   /* nothing moves until then (a constant segment, a begin time to come): sleep until it belongs to the next frame */
            constexpr int64_t max_sleep = 5000000;   /* 0.5 s: recheck CLOCK_BOOTTIME after host suspend */
            int64_t wait = 0;
            if (next != never) {
                int64_t diff = next - st.next;
                if (diff >= max_sleep) wait = max_sleep;
                else {
                    int64_t align = diff > 0 ? (diff + period - 1) / period * period : 0;
                    wait = std::min<int64_t>(std::max<int64_t>(st.last + align - st.now, 10000), max_sleep);
                }
            }
            struct timespec ts = { (time_t)(wait / 10000000), (long)(wait % 10000000 * 100) };
            __atomic_store_n(&animator_sleeps, true, __ATOMIC_SEQ_CST);
            tt_futex_wait(&animator_calls, calls, wait ? &ts : NULL);
            __atomic_store_n(&animator_sleeps, false, __ATOMIC_RELAXED);
            pthread_mutex_lock(&lock);
            continue;
        }
        while (!due->v.empty()) {
            Target *t = due->v.back().t;
            ComNode *dev = due->v.back().dev;
            animator_show(t, dev, st.next, period);
            { SysvLock l; due->v.back().dev = NULL; }
            if (dev) com_unpin(dev);
            Target *del = NULL;
            {
                SysvLock l;
                due->v.back().t = NULL;
                due->v.pop_back();
                del = t->drop(&due->junk);
            }
            delete del;
            due->junk.release();
        }
        due_seh.held(nullptr);
        due_end.held(nullptr);
        int mon = clock_monitor();
        if (mon >= 0) tt_vblank_wait(mon, tt_vblank_now());
        else {
            int64_t wait_100ns = std::min<int64_t>(std::max<int64_t>(10000, st.next - (int64_t)tt_qpc_100ns()), 10000000LL);
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            int64_t ns = (int64_t)ts.tv_nsec + wait_100ns * 100LL;
            ts.tv_sec += (time_t)(ns / 1000000000LL);
            ts.tv_nsec = (long)(ns % 1000000000LL);
            while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL) == EINTR) {}
        }
        pthread_mutex_lock(&lock);
    }
    runs_u.held(nullptr);
    __atomic_store_n(&animator_runs, false, __ATOMIC_SEQ_CST);
    pthread_mutex_unlock(&lock);
    delete due;
    return 0;
}
void start_animator()
{
    if (void *vt = __atomic_exchange_n(&pin_wanted, (void *)NULL, __ATOMIC_RELAXED)) {
        HMODULE m = NULL;
        DCOMP_K32("GetModuleHandleExW", BOOL (WINAPI *)(DWORD, const void *, HMODULE *))(1 /* PIN */ | 4 /* FROM_ADDRESS */, vt, &m);
    }
    tt::UnwindUndo runs_u((void *)nullptr, [](void *p) {
        if (!p) return;
        tt::PlainLock l(lock);
        __atomic_store_n(&animator_runs, false, __ATOMIC_SEQ_CST);
    }, true);
    {
        SysvLock l;
        __atomic_store_n(&animator_wanted, false, __ATOMIC_RELAXED);
        if (animator_runs) return;
        __atomic_store_n(&animator_runs, true, __ATOMIC_SEQ_CST);
        runs_u.held((void *)(uintptr_t)1);
    }
    AnimatorWaitHandle *th = new (std::nothrow) AnimatorWaitHandle{ NULL, NULL, NULL };
    tt_nosuspend_enter();
    HANDLE h = DCOMP_K32("CreateThread", HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *))(NULL, 0, animator_main, NULL, 0, NULL);
    if (h) {
        runs_u.end();
        tt_object *hobj = tt_handle_get(h, TT_OBJ_THREAD);
        if (hobj && th) {
            th->h = h;
            th->obj = hobj;
            animator_retire_wait(th);
            th = NULL;
            hobj = NULL;
        }
        tt_nosuspend_leave();
        delete th;
        if (hobj) {
            tt_handle_close_if(h, hobj);
            tt_object_release(hobj);
        } else {
            animator_drain_retired_waits();
        }
        return;
    }
    tt_nosuspend_leave();
    delete th;
    SysvLock l;
    __atomic_store_n(&animator_runs, false, __ATOMIC_SEQ_CST);
    runs_u.end();
    TT_TRACE("dcomp: no thread for animations: they move at the program's commits and presents only\n");
}
