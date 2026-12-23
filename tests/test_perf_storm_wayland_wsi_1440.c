/*
 * Wave 1440 Performance Storm Benchmark Suite 7c: Wayland WSI on a live compositor.
 * Measures 1T & 8T throughput + p50/p99 latency with strict correctness checks.
 *   STORM <name> threads=<N> ops=<K> wall_ms=<M> ns_op=<X> p50_ns=<P50> p99_ns=<P99> ops_s=<R>
 * Needs a compositor and TITANIA_TEST_HOOKS=1 (what was really committed to a surface); else it prints SKIP.
 */
#define VK_USE_PLATFORM_WIN32_KHR
#define VK_NO_PROTOTYPES
#include <windows.h>
#include <dwmapi.h>
#include <vulkan/vulkan.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "test_hooks.h"

#define MAX_THREADS 8
#define SAMPLES_PER_THREAD 256

static double g_qpc_ns_per_tick = 0.0;
static volatile LONG g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, msg, (unsigned long)GetLastError()); \
    } \
} while (0)

static inline int64_t qpc_now(void)
{
    LARGE_INTEGER li;
    QueryPerformanceCounter(&li);
    return (int64_t)li.QuadPart;
}

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da < db) ? -1 : (da > db) ? 1 : 0;
}

typedef struct StormCtx StormCtx;
typedef void (*storm_worker_fn)(StormCtx *ctx, int tid);
typedef int (*storm_op_fn)(void *state, int i);   /* one operation; 0 = a check failed */

struct StormCtx {
    const char *name;
    int nthreads;
    int ops_per_thread;
    int mode;
    HANDLE ready_ev[MAX_THREADS];
    HANDLE start_ev;
    HANDLE done_ev;
    volatile LONG done_count;
    storm_worker_fn fn;
    double samples[MAX_THREADS][SAMPLES_PER_THREAD];
    int nsamples[MAX_THREADS];
};

typedef struct {
    StormCtx *ctx;
    int tid;
} ThreadArg;

static DWORD WINAPI storm_thread_entry(void *arg)
{
    ThreadArg *ta = (ThreadArg *)arg;
    ta->ctx->fn(ta->ctx, ta->tid);
    return 0;
}

/* The timed loop between the start and done barriers. A worker whose setup failed still passes both.
 * Every operation here takes microseconds or more, so samples are single operations, spread over the whole run. */
static void storm_loop(StormCtx *ctx, int tid, int setup_ok, storm_op_fn op, void *state)
{
    int ops = ctx->ops_per_thread;
    int stride = (ops + SAMPLES_PER_THREAD - 1) / SAMPLES_PER_THREAD;
    int bad = 0;

    SetEvent(ctx->ready_ev[tid]);
    DWORD wr = WaitForSingleObject(ctx->start_ev, 30000);
    CHECK(wr == WAIT_OBJECT_0, "start barrier wait");

    for (int i = 0; setup_ok && !bad && i < ops; i++) {   /* a frame that never comes takes 5 s: one is enough */
        if (i % stride) {
            bad += !op(state, i);
        } else {
            int64_t s0 = qpc_now();
            bad += !op(state, i);
            int64_t s1 = qpc_now();
            ctx->samples[tid][ctx->nsamples[tid]++] = (double)(s1 - s0) * g_qpc_ns_per_tick;
        }
    }
    if (InterlockedIncrement(&ctx->done_count) == ctx->nthreads)
        SetEvent(ctx->done_ev);
    CHECK(setup_ok, ctx->name);
    CHECK(bad == 0, ctx->name);
}

static void print_storm_line(const char *name, int reported_threads, int64_t total_ops,
                             double wall_ns, double *samples, int n)
{
    if (wall_ns < 1.0) wall_ns = 1.0;
    double ns_op = wall_ns / (double)total_ops;
    double p50 = ns_op, p99 = ns_op;
    if (n > 0) {
        qsort(samples, (size_t)n, sizeof(double), cmp_double);
        p50 = samples[n / 2];
        p99 = samples[(n * 99) / 100];
    }
    printf("STORM %s threads=%d ops=%lld wall_ms=%.2f ns_op=%.1f p50_ns=%.1f p99_ns=%.1f ops_s=%.0f\n",
           name, reported_threads, (long long)total_ops, wall_ns / 1e6, ns_op, p50, p99,
           (double)total_ops * 1e9 / wall_ns);
    fflush(stdout);
}

/* returns the wall time in ns */
static double run_storm(const char *name, int nthreads, int ops_per_thread, int mode, storm_worker_fn fn)
{
    StormCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.name = name;
    ctx.nthreads = nthreads;
    ctx.ops_per_thread = ops_per_thread;
    ctx.mode = mode;
    ctx.fn = fn;
    ctx.start_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ctx.start_ev != NULL && ctx.done_ev != NULL, "CreateEvent start/done");

    HANDLE th[MAX_THREADS];
    ThreadArg args[MAX_THREADS];
    for (int i = 0; i < nthreads; i++) {
        ctx.ready_ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ctx.ready_ev[i] != NULL, "CreateEvent ready_ev");
        args[i].ctx = &ctx;
        args[i].tid = i;
        th[i] = CreateThread(NULL, 0, storm_thread_entry, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread worker");
    }

    DWORD wr = WaitForMultipleObjects((DWORD)nthreads, ctx.ready_ev, TRUE, 30000);
    CHECK(wr == WAIT_OBJECT_0, "WaitForMultipleObjects ready");

    int64_t t0 = qpc_now();
    SetEvent(ctx.start_ev);
    wr = WaitForSingleObject(ctx.done_ev, 60000);
    int64_t t1 = qpc_now();
    CHECK(wr == WAIT_OBJECT_0, "WaitForSingleObject done_ev");

    wr = WaitForMultipleObjects((DWORD)nthreads, th, TRUE, 60000);
    CHECK(wr == WAIT_OBJECT_0, "WaitForMultipleObjects finish");
    if (wr != WAIT_OBJECT_0) {   /* the workers still use this frame */
        printf("TEST_PERF_STORM_WAYLAND_WSI_1440 FAILED (%s hangs)\n", name);
        fflush(stdout);
        ExitProcess(1);
    }

    double merged[MAX_THREADS * SAMPLES_PER_THREAD];
    int total_samples = 0;
    for (int i = 0; i < nthreads; i++) {
        for (int j = 0; j < ctx.nsamples[i]; j++)
            merged[total_samples++] = ctx.samples[i][j];
        CloseHandle(th[i]);
        CloseHandle(ctx.ready_ev[i]);
    }
    CloseHandle(ctx.done_ev);
    CloseHandle(ctx.start_ev);

    double wall_ns = (double)(t1 - t0) * g_qpc_ns_per_tick;
    print_storm_line(name, nthreads, (int64_t)nthreads * (int64_t)ops_per_thread, wall_ns, merged, total_samples);
    return wall_ns;
}

/* ================================================================== windows and what reached the compositor */
#define WIN_W 320
#define WIN_H 200
#define NO_FRAME 0xDEADBEEFu
/* a colour per thread and operation; every channel is below 0x80, so it is also valid premultiplied at half alpha */
#define TAG(tid, i) ((DWORD)((tid) + 1) << 16 | ((DWORD)(i) >> 7 & 0x7F) << 8 | ((DWORD)(i) & 0x7F))

static int (WINAPI *p_frames)(HWND, int, int, DWORD *, RECT *, int);             /* frames committed since the last call */
static BOOL (WINAPI *p_compose)(HWND, int, int, DWORD *, DWORD *, int *);        /* a pixel of the last frame */
static int (WINAPI *p_pace)(HWND, int, LONGLONG *, int, void *, const LONGLONG *);   /* [10] & 2: configured */

typedef struct {
    HWND h;
    HDC mem;
    HBITMAP bmp;
    HGDIOBJ old;
    DWORD *px;    /* WIN_H lines mostly transparent with an opaque logo, then WIN_H opaque ones */
    DWORD tag;    /* the first pixel of the last frame handed over */
    int tid;
    int paints;
} Win;

static LRESULT CALLBACK win_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCCREATE)
        SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW *)lp)->lpCreateParams);
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) {
        Win *w = (Win *)GetWindowLongPtrW(h, GWLP_USERDATA);
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        w->paints += dc && BitBlt(dc, 0, 0, WIN_W, WIN_H, w->mem, 0, 0, SRCCOPY);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

/* pumps until the frame last committed to h's surface has `want` in its first pixel (NO_FRAME: until there is one) */
static int wait_frame(HWND h, DWORD mask, DWORD want)
{
    int64_t end = qpc_now() + (int64_t)(5e9 / g_qpc_ns_per_tick);
    do {
        LONGLONG st[11] = { 0 };
        DWORD argb = NO_FRAME, mult;
        int rects;
        pump();
        if (p_pace(h, 0, st, 11, NULL, NULL) == 11 && (st[10] & 2) && p_compose(h, 0, 0, &argb, &mult, &rects)
            && argb != NO_FRAME && (want == NO_FRAME || (argb & mask) == want))
            return 1;
        SwitchToThread();
    } while (qpc_now() < end);
    return 0;
}

static int win_open(Win *w, int tid, DWORD ex, DWORD style)
{
    memset(w, 0, sizeof *w);
    w->tid = tid;
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = WIN_W;
    bi.bmiHeader.biHeight = -2 * WIN_H;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    w->mem = CreateCompatibleDC(NULL);
    w->bmp = CreateDIBSection(w->mem, &bi, DIB_RGB_COLORS, (void **)&w->px, NULL, 0);
    if (!w->mem || !w->bmp || !w->px) return 0;
    w->old = SelectObject(w->mem, w->bmp);
    for (int y = 0; y < 2 * WIN_H; y++)
        for (int x = 0; x < WIN_W; x++) {
            int logo = x >= WIN_W / 4 && x < WIN_W * 3 / 4 && y >= WIN_H / 4 && y < WIN_H * 3 / 4;
            w->px[y * WIN_W + x] = y >= WIN_H || logo ? 0xFF000000u | (DWORD)(x & 0xFF) << 8 | (DWORD)(y & 0xFF) : 0;
        }
    w->h = CreateWindowExW(ex, L"Storm7c", L"storm 7c", style, 40 + tid * 60, 40 + tid * 30, WIN_W, WIN_H,
                           NULL, NULL, GetModuleHandleW(NULL), w);
    return w->h != NULL;
}

/* a toplevel painted by WM_PAINT, its first frame committed */
static int win_open_shown(Win *w, int tid)
{
    if (!win_open(w, tid, 0, WS_OVERLAPPEDWINDOW)) return 0;
    w->px[0] = w->tag = TAG(tid, 0x3FFF);
    ShowWindow(w->h, SW_SHOWNOACTIVATE);
    return UpdateWindow(w->h) && wait_frame(w->h, 0xFFFFFF, w->tag);
}

static void win_close(Win *w)
{
    CHECK(!w->h || DestroyWindow(w->h), "DestroyWindow");
    pump();
    if (w->old) SelectObject(w->mem, w->old);
    CHECK(DeleteObject(w->bmp) && DeleteDC(w->mem), "window bitmap cleanup");
}

static volatile LONG g_committed;   /* frames the running storm's windows committed */

/* the storm's last frame reaches the surface however many before it were replaced, and none is made up */
static void check_commits(Win *w, int setup_ok, int ops, DWORD mask)
{
    CHECK(setup_ok && wait_frame(w->h, mask, w->tag), "the last frame reaches the compositor");
    int n = p_frames(w->h, -1, 0, NULL, NULL, 0);
    CHECK(n >= 1 && n <= ops, "frames committed");
    InterlockedExchangeAdd(&g_committed, n);
}

static double run_commit_storm(const char *name, int nthreads, int ops, int mode, storm_worker_fn fn)
{
    g_committed = 0;
    double wall = run_storm(name, nthreads, ops, mode, fn);
    printf("INFO %s threads=%d frames_committed=%ld frames_drawn=%d\n", name, nthreads, (long)g_committed, nthreads * ops);
    return wall;
}

/* ================================================================== 1. wl_gdi_commit */
static int op_gdi_commit(void *state, int i)
{
    Win *w = (Win *)state;
    int before = w->paints;
    w->px[0] = w->tag = TAG(w->tid, i);
    int ok = InvalidateRect(w->h, NULL, FALSE) && UpdateWindow(w->h) && w->paints == before + 1;
    pump();
    return ok;
}

static int op_gdi_paced(void *state, int i)
{
    return op_gdi_commit(state, i) && DwmFlush() == S_OK;
}

static void fn_gdi_commit(StormCtx *ctx, int tid)   /* mode 1: one frame per refresh */
{
    Win w;
    int ok = win_open_shown(&w, tid) && p_frames(w.h, 0, 0, NULL, NULL, 0) >= 0;
    storm_loop(ctx, tid, ok, ctx->mode ? op_gdi_paced : op_gdi_commit, &w);
    check_commits(&w, ok, ctx->ops_per_thread, 0xFFFFFF);
    win_close(&w);
}

/* ================================================================== 2. wl_layered_ulw_commit */
static int op_ulw(void *state, int i)   /* a mostly transparent splash and an opaque overlay in turn */
{
    Win *w = (Win *)state;
    POINT src = { 0, (i & 1) * WIN_H };
    SIZE sz = { WIN_W, WIN_H };
    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    w->px[src.y * WIN_W] = w->tag = ((i & 1) ? 0xFF000000u : 0x80000000u) | TAG(w->tid, i);
    BOOL ok = UpdateLayeredWindow(w->h, NULL, NULL, &sz, w->mem, &src, 0, &bf, ULW_ALPHA);
    pump();
    return ok;
}

static void fn_ulw(StormCtx *ctx, int tid)
{
    Win w;
    int ok = win_open(&w, tid, WS_EX_LAYERED | WS_EX_TOOLWINDOW, WS_POPUP);
    if (ok) ShowWindow(w.h, SW_SHOWNOACTIVATE);
    ok = ok && op_ulw(&w, 0x3FFF) && wait_frame(w.h, 0xFFFFFFFF, w.tag) && p_frames(w.h, 0, 0, NULL, NULL, 0) >= 0;
    storm_loop(ctx, tid, ok, op_ulw, &w);
    check_commits(&w, ok, ctx->ops_per_thread, 0xFFFFFFFF);
    win_close(&w);
}

/* ================================================================== 3. wl_popup_churn */
typedef struct {
    Win owner;
    const WCHAR *cls;
    HWND combo, list;
} PopupState;

/* create, show, first frame on the surface (a round trip through the compositor's configure), move, destroy */
static int op_popup(void *state, int i)
{
    PopupState *s = (PopupState *)state;
    RECT o, r;
    s->owner.px[0] = TAG(s->owner.tid, i);
    if (!GetWindowRect(s->owner.h, &o)) return 0;
    int x = o.left + 20 + i % 16, y = o.top + 40;
    HWND h = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE, s->cls, L"popup", WS_POPUP, x, y, 160, 90,
                             s->owner.h, NULL, GetModuleHandleW(NULL), &s->owner);
    if (!h) return 0;
    ShowWindow(h, SW_SHOWNOACTIVATE);
    int ok = UpdateWindow(h) && wait_frame(h, 0xFFFFFF, TAG(s->owner.tid, i))
        && SetWindowPos(h, NULL, x + 8, y + 8, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE)
        && GetWindowRect(h, &r) && r.left == x + 8 && r.top == y + 8 && r.right - r.left == 160 && r.bottom - r.top == 90;
    ok = DestroyWindow(h) && !IsWindow(h) && ok;
    pump();
    return ok;
}

static void fn_popup(StormCtx *ctx, int tid)   /* mode 0: an xdg_popup, 1: a toplevel with a parent */
{
    PopupState s;
    s.cls = ctx->mode ? L"Storm7c" : L"tooltips_class32";
    int ok = win_open_shown(&s.owner, tid);
    storm_loop(ctx, tid, ok, op_popup, &s);
    win_close(&s.owner);
}

static int op_combo(void *state, int i)
{
    PopupState *s = (PopupState *)state;
    (void)i;
    SendMessageW(s->combo, CB_SHOWDROPDOWN, TRUE, 0);
    int ok = SendMessageW(s->combo, CB_GETDROPPEDSTATE, 0, 0) && IsWindowVisible(s->list) && wait_frame(s->list, 0, NO_FRAME);
    SendMessageW(s->combo, CB_SHOWDROPDOWN, FALSE, 0);
    pump();
    return ok && !SendMessageW(s->combo, CB_GETDROPPEDSTATE, 0, 0) && !IsWindowVisible(s->list);
}

static void fn_combo(StormCtx *ctx, int tid)
{
    PopupState s;
    int ok = win_open_shown(&s.owner, tid);
    s.combo = CreateWindowExW(0, L"ComboBox", NULL, WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST, 10, 10, 140, 120,
                              s.owner.h, (HMENU)1, GetModuleHandleW(NULL), NULL);
    for (int k = 0; k < 6; k++) ok = SendMessageW(s.combo, CB_ADDSTRING, 0, (LPARAM)L"entry") == k && ok;
    COMBOBOXINFO ci;
    memset(&ci, 0, sizeof ci);
    ci.cbSize = sizeof ci;
    ok = GetComboBoxInfo(s.combo, &ci) && ci.hwndList && ok;
    s.list = ci.hwndList;
    storm_loop(ctx, tid, ok, op_combo, &s);
    win_close(&s.owner);
}

/* ================================================================== 4. wl_vk_present */
#define MAX_IMAGES 16
#define FIFO_FRAMES 180
#define MAILBOX_FRAMES 600

#define VK_INSTANCE_FUNCS(X) X(vkCreateWin32SurfaceKHR) X(vkDestroySurfaceKHR) X(vkEnumeratePhysicalDevices) \
    X(vkGetPhysicalDeviceProperties) X(vkGetPhysicalDeviceQueueFamilyProperties) X(vkGetPhysicalDeviceSurfaceSupportKHR) \
    X(vkGetPhysicalDeviceSurfaceCapabilitiesKHR) X(vkGetPhysicalDeviceSurfaceFormatsKHR) \
    X(vkGetPhysicalDeviceSurfacePresentModesKHR) X(vkCreateDevice) X(vkGetDeviceProcAddr) X(vkDestroyInstance)
#define VK_DEVICE_FUNCS(X) X(vkGetDeviceQueue) X(vkCreateCommandPool) X(vkDestroyCommandPool) X(vkAllocateCommandBuffers) \
    X(vkCreateFence) X(vkDestroyFence) X(vkWaitForFences) X(vkResetFences) X(vkBeginCommandBuffer) X(vkEndCommandBuffer) \
    X(vkCmdPipelineBarrier) X(vkCmdClearColorImage) X(vkQueueSubmit) X(vkDeviceWaitIdle) X(vkDestroyDevice) \
    X(vkCreateSwapchainKHR) X(vkDestroySwapchainKHR) X(vkGetSwapchainImagesKHR) X(vkAcquireNextImageKHR) X(vkQueuePresentKHR)
#define VK_DECLARE(f) static PFN_##f f;
VK_INSTANCE_FUNCS(VK_DECLARE)
VK_DEVICE_FUNCS(VK_DECLARE)

static VkInstance g_inst;
static VkPhysicalDevice g_pd;
static VkDevice g_dev;
static VkQueue g_queue;
static uint32_t g_qf;
static int g_mailbox;   /* the surface offers MAILBOX */

typedef struct {
    Win w;
    VkSwapchainKHR sc;
    VkImage img[MAX_IMAGES];
    uint32_t nimg;
    VkCommandPool pool;
    VkCommandBuffer cb;
    VkFence fence;
} Presenter;

static double g_acquire_ns[MAILBOX_FRAMES], g_present_ns[MAILBOX_FRAMES];

static VkSurfaceKHR make_surface(HWND h)
{
    VkWin32SurfaceCreateInfoKHR si = { .sType = VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR,
                                       .hinstance = GetModuleHandleW(NULL), .hwnd = h };
    VkSurfaceKHR surf = VK_NULL_HANDLE;
    CHECK(vkCreateWin32SurfaceKHR(g_inst, &si, NULL, &surf) == VK_SUCCESS && surf, "vkCreateWin32SurfaceKHR");
    return surf;
}

/* the first device that presents to a window here, as a game picks it; its queue family and MAILBOX support */
static void pick_device(VkSurfaceKHR surf)
{
    VkPhysicalDevice pds[8];
    uint32_t n = 8;
    VkResult r = vkEnumeratePhysicalDevices(g_inst, &n, pds);
    if (r != VK_SUCCESS && r != VK_INCOMPLETE) n = 0;
    for (uint32_t d = 0; d < n && !g_pd; d++) {
        VkQueueFamilyProperties qf[8];
        uint32_t nq = 8;
        vkGetPhysicalDeviceQueueFamilyProperties(pds[d], &nq, qf);
        for (uint32_t q = 0; q < nq && !g_pd; q++) {
            VkBool32 can = VK_FALSE;
            if ((qf[q].queueFlags & VK_QUEUE_GRAPHICS_BIT)
                && vkGetPhysicalDeviceSurfaceSupportKHR(pds[d], q, surf, &can) == VK_SUCCESS && can) {
                g_pd = pds[d];
                g_qf = q;
            }
        }
    }
    if (!g_pd) return;
    VkPhysicalDeviceProperties p;
    vkGetPhysicalDeviceProperties(g_pd, &p);
    printf("INFO vulkan device=%s\n", p.deviceName);
    VkPresentModeKHR modes[8];
    int fifo = 0;
    n = 8;
    r = vkGetPhysicalDeviceSurfacePresentModesKHR(g_pd, surf, &n, modes);
    for (uint32_t i = 0; (r == VK_SUCCESS || r == VK_INCOMPLETE) && i < n; i++) {
        fifo |= modes[i] == VK_PRESENT_MODE_FIFO_KHR;
        g_mailbox |= modes[i] == VK_PRESENT_MODE_MAILBOX_KHR;
    }
    CHECK(fifo, "every surface offers FIFO");
}

/* NULL, or why nothing here presents to a window (a skip); whatever fails after that is a failure */
static const char *vk_open(void)
{
    static const char *const iext[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    static const char *const dext[] = { "VK_KHR_swapchain" };
    HMODULE m = LoadLibraryA("vulkan-1.dll");
    PFN_vkGetInstanceProcAddr gipa = m ? (PFN_vkGetInstanceProcAddr)(void *)GetProcAddress(m, "vkGetInstanceProcAddr") : NULL;
    PFN_vkCreateInstance vkCreateInstance = gipa ? (PFN_vkCreateInstance)(void *)gipa(NULL, "vkCreateInstance") : NULL;
    if (!vkCreateInstance) return "no Vulkan loader";
    VkApplicationInfo ai = { .sType = VK_STRUCTURE_TYPE_APPLICATION_INFO, .apiVersion = VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ici = { .sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, .pApplicationInfo = &ai,
                                 .enabledExtensionCount = 2, .ppEnabledExtensionNames = iext };
    if (vkCreateInstance(&ici, NULL, &g_inst) != VK_SUCCESS) return "no Vulkan driver with window surfaces";
    int all = 1;
#define VK_LOAD_INSTANCE(f) f = (PFN_##f)(void *)gipa(g_inst, #f); all &= f != NULL;
    VK_INSTANCE_FUNCS(VK_LOAD_INSTANCE)
    CHECK(all, "vkGetInstanceProcAddr");
    if (!all) return "missing instance functions";

    Win w;
    int ok = win_open_shown(&w, 0);
    CHECK(ok, "window for the device choice");
    VkSurfaceKHR surf = ok ? make_surface(w.h) : VK_NULL_HANDLE;
    if (surf) {
        pick_device(surf);
        vkDestroySurfaceKHR(g_inst, surf, NULL);
    }
    win_close(&w);
    if (!g_pd) return "no device presents to the window";

    float prio = 1.0f;
    VkDeviceQueueCreateInfo qi = { .sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO, .queueFamilyIndex = g_qf,
                                   .queueCount = 1, .pQueuePriorities = &prio };
    VkDeviceCreateInfo di = { .sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO, .queueCreateInfoCount = 1, .pQueueCreateInfos = &qi,
                              .enabledExtensionCount = 1, .ppEnabledExtensionNames = dext };
    VkResult r = vkCreateDevice(g_pd, &di, NULL, &g_dev);
    CHECK(r == VK_SUCCESS && g_dev, "vkCreateDevice");
    if (r != VK_SUCCESS) { g_dev = VK_NULL_HANDLE; return "vkCreateDevice failed"; }
#define VK_LOAD_DEVICE(f) f = (PFN_##f)(void *)vkGetDeviceProcAddr(g_dev, #f); all &= f != NULL;
    VK_DEVICE_FUNCS(VK_LOAD_DEVICE)
    CHECK(all, "vkGetDeviceProcAddr");
    if (!all) return "missing device functions";
    vkGetDeviceQueue(g_dev, g_qf, 0, &g_queue);
    return NULL;
}

static int make_swapchain(Presenter *p, VkSurfaceKHR surf, VkPresentModeKHR mode)
{
    VkSurfaceCapabilitiesKHR caps;
    VkSurfaceFormatKHR fmt;
    uint32_t nf = 1;
    if (vkGetPhysicalDeviceSurfaceCapabilitiesKHR(g_pd, surf, &caps) != VK_SUCCESS) return 0;
    VkResult r = vkGetPhysicalDeviceSurfaceFormatsKHR(g_pd, surf, &nf, &fmt);
    if ((r != VK_SUCCESS && r != VK_INCOMPLETE) || !nf) return 0;
    uint32_t want = caps.minImageCount + 1;
    if (want > caps.maxImageCount) want = caps.maxImageCount;   /* never 0 (no limit) from a Windows driver */
    VkSwapchainCreateInfoKHR ci = { .sType = VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR, .surface = surf, .minImageCount = want,
        .imageFormat = fmt.format, .imageColorSpace = fmt.colorSpace, .imageExtent = caps.currentExtent, .imageArrayLayers = 1,
        .imageUsage = VK_IMAGE_USAGE_TRANSFER_DST_BIT, .preTransform = caps.currentTransform,
        .compositeAlpha = VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR, .presentMode = mode, .clipped = VK_TRUE };
    if (vkCreateSwapchainKHR(g_dev, &ci, NULL, &p->sc) != VK_SUCCESS) return 0;
    p->nimg = MAX_IMAGES;
    return vkGetSwapchainImagesKHR(g_dev, p->sc, &p->nimg, p->img) == VK_SUCCESS && p->nimg >= want;
}

static int clear_image(Presenter *p, VkImage img, int i)
{
    VkCommandBufferBeginInfo bi = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
                                    .flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT };
    VkImageSubresourceRange all = { VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1 };
    VkImageMemoryBarrier b = { .sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER, .dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT,
        .oldLayout = VK_IMAGE_LAYOUT_UNDEFINED, .newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
        .srcQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED, .dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED,
        .image = img, .subresourceRange = all };
    VkClearColorValue c = { { (float)(i % 60) / 60.0f, 0.5f, 0.25f, 1.0f } };
    if (vkBeginCommandBuffer(p->cb, &bi) != VK_SUCCESS) return 0;
    vkCmdPipelineBarrier(p->cb, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT, 0, 0, NULL, 0, NULL, 1, &b);
    vkCmdClearColorImage(p->cb, img, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL, &c, 1, &all);
    b.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    b.dstAccessMask = 0;
    b.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    b.newLayout = VK_IMAGE_LAYOUT_PRESENT_SRC_KHR;
    vkCmdPipelineBarrier(p->cb, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT, 0, 0, NULL, 0, NULL, 1, &b);
    VkSubmitInfo si = { .sType = VK_STRUCTURE_TYPE_SUBMIT_INFO, .commandBufferCount = 1, .pCommandBuffers = &p->cb };
    return vkEndCommandBuffer(p->cb) == VK_SUCCESS && vkQueueSubmit(g_queue, 1, &si, p->fence) == VK_SUCCESS
        && vkWaitForFences(g_dev, 1, &p->fence, VK_TRUE, 5000000000ull) == VK_SUCCESS
        && vkResetFences(g_dev, 1, &p->fence) == VK_SUCCESS;
}

static int op_vk_present(void *state, int i)
{
    Presenter *p = (Presenter *)state;
    uint32_t idx = UINT32_MAX;
    int64_t t0 = qpc_now();
    VkResult r = vkAcquireNextImageKHR(g_dev, p->sc, 5000000000ull, VK_NULL_HANDLE, p->fence, &idx);
    if ((r != VK_SUCCESS && r != VK_SUBOPTIMAL_KHR) || idx >= p->nimg) return 0;
    /* the fence too: only then has the compositor really let go of the image */
    if (vkWaitForFences(g_dev, 1, &p->fence, VK_TRUE, 5000000000ull) != VK_SUCCESS
        || vkResetFences(g_dev, 1, &p->fence) != VK_SUCCESS) return 0;
    int64_t t1 = qpc_now();
    if (!clear_image(p, p->img[idx], i)) return 0;
    VkPresentInfoKHR pi = { .sType = VK_STRUCTURE_TYPE_PRESENT_INFO_KHR, .swapchainCount = 1, .pSwapchains = &p->sc, .pImageIndices = &idx };
    int64_t t2 = qpc_now();
    r = vkQueuePresentKHR(g_queue, &pi);
    int64_t t3 = qpc_now();
    g_acquire_ns[i] = (double)(t1 - t0) * g_qpc_ns_per_tick;
    g_present_ns[i] = (double)(t3 - t2) * g_qpc_ns_per_tick;
    pump();
    return r == VK_SUCCESS || r == VK_SUBOPTIMAL_KHR;
}

static void fn_vk_present(StormCtx *ctx, int tid)
{
    Presenter p;
    memset(&p, 0, sizeof p);
    int ok = win_open_shown(&p.w, tid);
    VkSurfaceKHR surf = ok ? make_surface(p.w.h) : VK_NULL_HANDLE;
    VkCommandPoolCreateInfo pi = { .sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
                                   .flags = VK_COMMAND_POOL_CREATE_RESET_COMMAND_BUFFER_BIT, .queueFamilyIndex = g_qf };
    VkFenceCreateInfo fi = { .sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO };
    ok = surf && make_swapchain(&p, surf, (VkPresentModeKHR)ctx->mode)
        && vkCreateCommandPool(g_dev, &pi, NULL, &p.pool) == VK_SUCCESS && vkCreateFence(g_dev, &fi, NULL, &p.fence) == VK_SUCCESS;
    VkCommandBufferAllocateInfo ai = { .sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO, .commandPool = p.pool,
                                       .level = VK_COMMAND_BUFFER_LEVEL_PRIMARY, .commandBufferCount = 1 };
    ok = ok && vkAllocateCommandBuffers(g_dev, &ai, &p.cb) == VK_SUCCESS;

    storm_loop(ctx, tid, ok, op_vk_present, &p);

    CHECK(vkDeviceWaitIdle(g_dev) == VK_SUCCESS, "vkDeviceWaitIdle");
    vkDestroyFence(g_dev, p.fence, NULL);
    vkDestroyCommandPool(g_dev, p.pool, NULL);
    vkDestroySwapchainKHR(g_dev, p.sc, NULL);
    vkDestroySurfaceKHR(g_inst, surf, NULL);
    win_close(&p.w);
}

static double run_vk_storm(const char *mode_name, int frames, VkPresentModeKHR mode)
{
    char name[64];
    double acquire = 0, present = 0;
    memset(g_acquire_ns, 0, sizeof g_acquire_ns);
    memset(g_present_ns, 0, sizeof g_present_ns);
    snprintf(name, sizeof name, "wl_vk_present_%s", mode_name);
    double wall = run_storm(name, 1, frames, (int)mode, fn_vk_present);
    for (int i = 0; i < frames; i++) {
        acquire += g_acquire_ns[i];
        present += g_present_ns[i];
    }
    /* the two halves of a frame that wait for the compositor (wall: their sum) */
    snprintf(name, sizeof name, "wl_vk_acquire_%s", mode_name);
    print_storm_line(name, 1, frames, acquire, g_acquire_ns, frames);
    snprintf(name, sizeof name, "wl_vk_queue_present_%s", mode_name);
    print_storm_line(name, 1, frames, present, g_present_ns, frames);
    return wall;
}

static void storm_vulkan(double period_ns)
{
    const char *why = vk_open();
    if (why) {
        printf("STORM wl_vk_present_fifo SKIPPED (%s)\n", why);
        printf("STORM wl_vk_present_mailbox SKIPPED (%s)\n", why);
    } else {
        double wall = run_vk_storm("fifo", FIFO_FRAMES, VK_PRESENT_MODE_FIFO_KHR);
        /* a queue's worth of frames goes out at once, the others wait for a refresh each */
        CHECK(wall >= 0.8 * (FIFO_FRAMES - MAX_IMAGES) * period_ns, "FIFO is paced to the refresh rate");
        if (g_mailbox) run_vk_storm("mailbox", MAILBOX_FRAMES, VK_PRESENT_MODE_MAILBOX_KHR);
        else printf("STORM wl_vk_present_mailbox SKIPPED (the surface has no MAILBOX)\n");
    }
    if (g_dev) vkDestroyDevice(g_dev, NULL);
    if (g_inst && vkDestroyInstance) vkDestroyInstance(g_inst, NULL);
}

int main(void)
{
    LARGE_INTEGER freq;
    CHECK(QueryPerformanceFrequency(&freq) && freq.QuadPart > 0, "QueryPerformanceFrequency");
    g_qpc_ns_per_tick = 1e9 / (double)freq.QuadPart;

    HMODULE u = GetModuleHandleW(L"user32.dll");
    p_frames = (int (WINAPI *)(HWND, int, int, DWORD *, RECT *, int))(void *)GetProcAddress(u, "TitaniaWlTestFrames");
    p_compose = (BOOL (WINAPI *)(HWND, int, int, DWORD *, DWORD *, int *))(void *)GetProcAddress(u, "TitaniaWlTestCompose");
    p_pace = (int (WINAPI *)(HWND, int, LONGLONG *, int, void *, const LONGLONG *))(void *)GetProcAddress(u, "TitaniaWlTestPace");
    CHECK((p_frames && p_compose && p_pace) || !test_hooks_on(), "a test hook is missing");

    /* the runtime makes a window of the tooltip class an xdg_popup of its owner; ours paints like the other windows */
    static const WCHAR *const classes[] = { L"Storm7c", L"tooltips_class32" };
    for (int i = 0; i < 2; i++) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = win_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.hCursor = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
        wc.lpszClassName = classes[i];
        CHECK(RegisterClassW(&wc), "RegisterClassW");
    }

    Win probe;
    int have = win_open(&probe, 0, 0, WS_POPUP);
    CHECK(have, "probe window");
    int live = have && p_frames && p_compose && p_pace && p_frames(probe.h, -1, 0, NULL, NULL, 0) >= 0;
    win_close(&probe);
    if (!live) {
        printf("TEST_PERF_STORM_WAYLAND_WSI_1440 %s (needs a live Wayland compositor and TITANIA_TEST_HOOKS=1)\n",
               g_fail ? "FAILED" : "SKIP");
        return g_fail != 0;
    }

    DWM_TIMING_INFO ti;
    memset(&ti, 0, sizeof ti);
    ti.cbSize = sizeof ti;
    CHECK(DwmGetCompositionTimingInfo(NULL, &ti) == S_OK && ti.qpcRefreshPeriod > 0, "DwmGetCompositionTimingInfo");
    double period_ns = (double)ti.qpcRefreshPeriod * g_qpc_ns_per_tick;
    printf("INFO refresh_period_ns=%.0f\n", period_ns);

    int64_t suite_t0 = qpc_now();

    run_commit_storm("wl_gdi_commit", 1, 2000, 0, fn_gdi_commit);
    run_commit_storm("wl_gdi_commit", 8, 500, 0, fn_gdi_commit);
    double wall = run_commit_storm("wl_gdi_commit_paced", 1, 120, 1, fn_gdi_commit);
    CHECK(wall >= 0.8 * 119 * period_ns, "DwmFlush paces frames to the refresh rate");

    run_commit_storm("wl_layered_ulw_commit", 1, 2000, 0, fn_ulw);
    run_commit_storm("wl_layered_ulw_commit", 8, 500, 0, fn_ulw);

    run_storm("wl_popup_churn", 1, 200, 0, fn_popup);
    run_storm("wl_popup_churn", 8, 50, 0, fn_popup);
    run_storm("wl_popup_toplevel_churn", 1, 100, 1, fn_popup);
    run_storm("wl_popup_toplevel_churn", 8, 25, 1, fn_popup);
    run_storm("wl_popup_combo", 1, 100, 0, fn_combo);

    storm_vulkan(period_ns);

    int64_t suite_t1 = qpc_now();
    printf("SUITE_WALL_MS=%.2f FAIL=%ld\n", (double)(suite_t1 - suite_t0) * g_qpc_ns_per_tick / 1e6, (long)g_fail);

    if (g_fail != 0) {
        printf("TEST_PERF_STORM_WAYLAND_WSI_1440 FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_PERF_STORM_WAYLAND_WSI_1440 OK\n");
    return 0;
}
