/* dcomp.cpp's animator: a thread that composes the targets in which something moves, once per frame of the clock
 * GetFrameStatistics shows. It is there only while a value moves (or will): started by the Commit or Present that
 * composed an animation, gone with the last one.
 *
 * Which thread may compose? A compose uses the content device's immediate context, which belongs to the program's
 * rendering thread. On Windows DWM composes in another process, so a program may animate and never call us again,
 * or draw at any moment: there is no thread of the program to borrow. Hence a thread of our own, made safe by
 * D3D11's own means: with ID3D11Multithread protection on, every context call takes the device's lock, and
 * Enter/Leave hold it over a whole compose, which leaves the program's pipeline state as it was.
 * - Who turns it on: the Commit or Present that composes the first animated frame. It uses the context itself just
 *   then, so the program has no other thread in it (or has the protection on already): nobody misses the change.
 *   It stays on (another Enter may be open when the animation ends) and costs a lock without contention per call.
 * - A device made D3D11_CREATE_DEVICE_SINGLETHREADED promised one thread for everything, reference counts
 *   included, and has no such lock: no animator. Nor when the program turns the protection off again. Its
 *   animations show the value of the moment at every Commit and Present of the program.
 * - Lock order: program threads take dcomp's lock and then the context's (a compose), or hold the context's (Enter) when
 *   they call Commit. So the animator enters the context first and only tries dcomp's lock; it never waits for one
 *   while it holds the other. */
TT_GUID(IID_ID3D11Multithread, 0x9b7e4e00, 0x342c, 0x4106, 0xa1, 0x9f, 0x4f, 0x27, 0x04, 0xf6, 0x89, 0xf0);
enum { DEV_GetCreationFlags = 38, MT_Enter = 3, MT_Leave = 4, MT_SetMultithreadProtected = 5, MT_GetMultithreadProtected = 6 };
pthread_cond_t animator_cv = PTHREAD_COND_INITIALIZER;   /* an animation was added (it may be sleeping through a constant stretch) */
bool animator_runs;

/* under the lock, on a thread of the program that just composed t: the animator goes on from here */
void animate(Target *t)
{
    if (t->mt_no) return;
    if (!t->mt) {
        void *ctx = NULL;
        bool single = vf<UINT (WINAPI *)(void *)>(t->chain_dev, DEV_GetCreationFlags)(t->chain_dev) & 1 /* D3D11_CREATE_DEVICE_SINGLETHREADED */;
        if (!single) vf<void (WINAPI *)(void *, void **)>(t->chain_dev, DEV_GetImmediateContext)(t->chain_dev, &ctx);
        if (ctx) qi(ctx, IID_ID3D11Multithread, &t->mt);
        rel(ctx);
        if (!t->mt) {
            t->mt_no = true;
            TT_TRACE("dcomp: target %p: a single-threaded D3D11 device: animations move at the program's commits and presents only\n", (void *)t);
            return;
        }
        if (!vf<BOOL (WINAPI *)(void *)>(t->mt, MT_GetMultithreadProtected)(t->mt)) vf<BOOL (WINAPI *)(void *, BOOL)>(t->mt, MT_SetMultithreadProtected)(t->mt, TRUE);
    }
    if (animator_runs) pthread_cond_signal(&animator_cv);
    else __atomic_store_n(&animator_wanted, true, __ATOMIC_RELAXED);
}
/* the frame at time frame for t, unless somebody composed it already */
void animator_show(Target *t, void *mt, int64_t frame, int64_t period)
{
    bool in = false;
    for (int i = 0; i < 10 && !in; i++) {
        if (i) usleep(200);
        if (!vf<BOOL (WINAPI *)(void *)>(mt, MT_GetMultithreadProtected)(mt)) {
            Lock l;
            if (t->mt == mt) { rel(t->mt); t->mt = NULL; t->mt_no = true; }
            TT_TRACE("dcomp: target %p: the program turned multithread protection off: animations move at its commits and presents only\n", (void *)t);
            return;
        }
        vf<void (WINAPI *)(void *)>(mt, MT_Enter)(mt);
        in = !pthread_mutex_trylock(&lock);
        if (!in) vf<void (WINAPI *)(void *)>(mt, MT_Leave)(mt);
    }
    if (!in) return;   /* (the program composes all the time: those frames are animated too) */
    void *chain = NULL;
    bool driven = t->steady && t->presented > frame - period * 3 / 2;   /* the program's own presents show every frame: this one too, or it is ours next time */
    if (t->mt == mt && !t->presenting && (t->pending || (t->scene.next <= frame && t->frame < frame - period / 2 && !driven))) {
        t->pending = false;
        tt_window *w = tt_window_get(t->hwnd);
        if (!w || w->destroyed) { rel(t->mt); t->mt = NULL; }   /* nothing to show it in any more */
        else if ((chain = compose(t, true))) t->presenting = t->by_animator = true;
        else t->scene.next = std::min(t->scene.next, frame + 2500000);   /* no size (minimized), or a surface being drawn: the last value is still to be shown */
    }
    pthread_mutex_unlock(&lock);
    vf<void (WINAPI *)(void *)>(mt, MT_Leave)(mt);
    if (!chain) return;
    present_chain(t, chain, 0);   /* (the vblank wait below paces) */
    rel(chain);
    Lock l;
    t->presenting = t->by_animator = false;
    pthread_cond_broadcast(&idle_cv);
}
WINAPI DWORD animator_main(void *)
{
    struct Due { Target *t; void *mt; };
    std::vector<Due> due;
    pthread_mutex_lock(&lock);
    for (;;) {
        FrameStats st;
        core_stats(&st);
        int64_t next = never, period = st.next - st.last;
        for (Target *t : targets) if (t->mt) next = std::min(next, t->pending ? 0 : t->scene.next);
        if (next == never) break;
        if (next > st.next) {   /* nothing moves until then (a constant segment, a begin time to come): sleep up to the frame before */
            int64_t at = tt_vblank_now() + std::min<int64_t>(next - st.now - period, 36000000000) * 100;
            struct timespec ts = { (time_t)(at / 1000000000), (long)(at % 1000000000) };
            pthread_cond_clockwait(&animator_cv, &lock, CLOCK_MONOTONIC, &ts);
            continue;
        }
        for (Target *t : targets) if (t->mt && (t->pending || t->scene.next <= st.next) && t->hold()) { ref(t->mt); due.push_back({ t, t->mt }); }
        pthread_mutex_unlock(&lock);
        bool again = false;
        for (Due &d : due) {
            animator_show(d.t, d.mt, st.next, period);
            { Lock l; again |= d.t->pending && d.t->mt && !d.t->presenting; }   /* a Commit came while it presented */
            rel(d.mt); d.t->Release();
        }
        due.clear();
        int mon = clock_monitor();
        if (again) usleep(200);
        else if (mon >= 0) tt_vblank_wait(mon, tt_vblank_now());
        else usleep((useconds_t)std::max<int64_t>(1000, (st.next - (int64_t)tt_qpc_100ns()) / 10));
        pthread_mutex_lock(&lock);
    }
    animator_runs = false;
    pthread_mutex_unlock(&lock);
    return 0;
}
/* outside the lock (a new thread runs the program's DllMain functions) */
void start_animator()
{
    {
        Lock l;
        __atomic_store_n(&animator_wanted, false, __ATOMIC_RELAXED);
        if (animator_runs) return;
        animator_runs = true;
    }
    HANDLE h = k32<HANDLE (WINAPI *)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *)>("CreateThread")(NULL, 0, animator_main, NULL, 0, NULL);
    if (h) { k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(h); return; }
    Lock l;
    animator_runs = false;
    TT_TRACE("dcomp: no thread for animations: they move at the program's commits and presents only\n");
}
