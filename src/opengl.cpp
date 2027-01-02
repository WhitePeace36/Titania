/*
 * opengl32.dll: WGL on EGL, GL calls straight into the host driver.
 *
 * Why this design (performance first):
 *  - Every GL call is one ms_abi -> SysV thunk (gen/gen_opengl.py) into the host driver's
 *    dispatch: no translation layer, no extra copies, the same driver path native Linux games
 *    take. GL-on-Vulkan (Zink) or a PE-side GL implementation would only add work.
 *  - Host functions come from glvnd's eglGetProcAddress once, at the first context: dispatch
 *    stubs valid for every context and thread, so a thunk is a load and an indirect jump.
 *  - Presentation: the window's content subsurface (the one Vulkan uses) through wl_egl_window.
 *    EGL's swap interval stays 0 and wglSwapIntervalEXT pacing is done here, with a frame
 *    callback and a timeout: Mesa's interval-1 path waits for frame callbacks without one, so a
 *    hidden or minimised window would hang SwapBuffers forever.
 *  - Mesa reads its per-application options (drirc: workarounds, glthread for listed games) by
 *    executable name; program_invocation_name is set to the game's .exe so they apply.
 *  - Without a compositor (tests, headless runs) windows render into pbuffers on Mesa's
 *    surfaceless platform; SwapBuffers then only flushes.
 *
 * WGL: pixel formats (fixed list matched to EGL configs; WGL_ARB_pixel_format, multisample,
 * sRGB), wglCreateContext(AttribsARB) incl. core/compat/ES profiles, debug/robust/no-error flags,
 * wglShareLists (before first use: the context is recreated sharing), make-current-read,
 * swap control, wglUseFontBitmaps (GDI glyphs -> glBitmap lists). Debug message callbacks are
 * trampolined (the app's callback is ms_abi; the driver may call it on a thread of its own).
 *
 * Limits: drawing to bitmaps (PFD_DRAW_TO_BITMAP), WGL_ARB_pbuffer, layer planes, overlays.
 * Child windows get their own positioned Wayland subsurface under their top-level.
 */
#define EGL_NO_X11
#define GL_GLEXT_PROTOTYPES
#include "titania.h"
#include "util/try_shared.h"
#include "display.h"
#include "gamma.h"
#include "frame_trace.h"
#include "util/guest_copy.h"
#include "util/guest_array.h"
#include "util/guest_probe.h"
#include "util/code_ptr.h"
#include "util/lru_map.h"
#include "util/nosuspend.h"
#include "util/plain_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_lock.h"
#include "util/unwind_undo.h"
#include "util/retire_drain.h"
#include "util/io_threads.h"
#include "util/try_alloc.h"
#include "util/tid_fast.h"
#include "user.h"
#include "gdi.h"
#include <GL/gl.h>
#include <GL/glext.h>
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <cmath>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern char *program_invocation_name, *program_invocation_short_name;
extern __thread bool tt_unwind_ending;
HWND tt_gdi_dc_window(HDC h);
DWORD tt_gdi_glyph_outline(HDC h, UINT ch, UINT fmt, void *gm, DWORD n, void *buf, const void *mat);
struct tt_wl_child;
struct tt_wl_detached_role;
struct tt_wl_child *tt_wl_child_create(struct tt_wl_window *ww, HWND hwnd, void **display);
void *tt_wl_child_surface(struct tt_wl_child *c);
bool  tt_wl_child_sync(struct tt_wl_child *c, struct tt_wl_window *new_ww);
bool  tt_wl_child_frame(struct tt_wl_child *c, uint32_t *seq);
void *tt_wl_child_detach(struct tt_wl_child *c);
void  tt_wl_child_destroy(struct tt_wl_child *c);
struct tt_wl_detached_role *tt_wl_defer_detach_content_surface(struct tt_wl_window *ww, void *wls);
struct tt_wl_detached_role *tt_wl_defer_detach_child(struct tt_wl_child *c);
void *tt_wl_finish_deferred_detach(struct tt_wl_detached_role *r);
void  tt_vk_window_destroyed(HWND hwnd);

/* the hand-written GL functions (gen_opengl.py SPECIAL) */
static WINAPI void tt_glDebugMessageCallback(GLDEBUGPROC cb, const void *user);
static WINAPI void tt_glDebugMessageCallbackARB(GLDEBUGPROCARB cb, const void *user);
static WINAPI void tt_glDebugMessageCallbackAMD(GLDEBUGPROCAMD cb, void *user);
#include "gl_thunks.inc"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static void (*p_glBlendBarrier)(void);
static WINAPI void tt_glBlendBarrier(void) { if (p_glBlendBarrier) { tt::NoSuspend ns; p_glBlendBarrier(); } }

static GLenum wrap_glGetError(void);

/* every host slot holds this until the driver has the function: a GL call without WGL (or after EGL failed) is a
 * no-op returning 0, as on Windows. Host ABI, the caller pops its arguments, so it fits every signature. */
static void *gl_noop() { return nullptr; }
__attribute__((constructor)) static void gl_noop_slots()
{
    for (const gl_func &f : gl_funcs) *f.host = (void *)gl_noop;
    p_glGetError = wrap_glGetError;
}

enum : DWORD {
    ERROR_INVALID_PIXEL_FORMAT = 2000, ERROR_BUSY_ = 170, ERROR_INVALID_OPERATION_ = 4317,
    ERROR_TRANSFORM_NOT_SUPPORTED_ = 2004,   /* (what wglMakeCurrent answers for the DC of a destroyed window) */
    ERROR_INVALID_VERSION_ARB = 0x2095, ERROR_INVALID_PROFILE_ARB = 0x2096,
};

/* ------------------------------------------------------------------ host EGL */

template <typename F> struct gl_ns_fn;
template <typename R, typename... Args> struct gl_ns_fn<R (*)(Args...)> {
    R (*fn)(Args...) = nullptr;
    gl_ns_fn &operator=(R (*p)(Args...)) { fn = p; return *this; }
    explicit operator bool() const { return fn != nullptr; }
    R operator()(Args... a) const {
        tt::NoSuspend ns;
        return fn(a...);
    }
};

#define EGL_FUNCS(X) X(eglGetProcAddress) X(eglGetPlatformDisplay) X(eglInitialize) X(eglBindAPI) X(eglQueryAPI) X(eglChooseConfig) \
    X(eglGetConfigAttrib) X(eglCreateContext) X(eglDestroyContext) X(eglMakeCurrent) X(eglCreatePlatformWindowSurface) \
    X(eglCreatePbufferSurface) X(eglDestroySurface) X(eglSwapInterval) X(eglGetError) X(eglQueryString) \
    X(eglSurfaceAttrib) X(eglQuerySurface)
#define X(n) static gl_ns_fn<decltype(&::n)> h_##n;
EGL_FUNCS(X)
#undef X
/* eglSwapBuffers blocks on Wayland wp_fifo_v1 / wl_buffer.release; keep it outside tt::NoSuspend
 * so SuspendThread / TerminateThread never stall or deadlock on a minimized/occluded window. */
static decltype(&::eglSwapBuffers) h_eglSwapBuffers;
static gl_ns_fn<struct wl_egl_window *(*)(void *surface, int w, int h)> h_wl_egl_window_create;
static gl_ns_fn<void (*)(struct wl_egl_window *)> h_wl_egl_window_destroy;
static gl_ns_fn<void (*)(struct wl_egl_window *, int w, int h, int dx, int dy)> h_wl_egl_window_resize;

struct pixfmt {
    int color_bits, r_bits, g_bits, b_bits, alpha;
    int r_shift, g_shift, b_shift, a_shift;
    int depth, stencil, samples;
    bool dbl, bitmap, gdi, has_win_cfg;
    EGLConfig cfg;
    EGLConfig pbuf_cfg;
    EGLConfig sl_cfg;   /* config on pbuf_dpy (surfaceless) for bitmap DCs */
};

static pthread_once_t gl_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t gl_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gl_cond;
static bool gl_ok, gl_wayland, has_no_config, has_colorspace, has_present_opaque, has_no_error, pbuf_has_no_config;
static EGLDisplay dpy = EGL_NO_DISPLAY, pbuf_dpy = EGL_NO_DISPLAY;
static std::vector<pixfmt> fmts;   /* index + 1 = pixel format number */
static std::unordered_map<HWND, int> win_format;
static std::unordered_map<HWND, HDC> win_format_dc;   /* the DC SetPixelFormat was called with last (gl_lock) */
static std::unordered_set<HDC> gone_dcs;              /* DestroyWindow-invalidated DCs (gl_lock) */
static uint32_t gone_dcs_live = 0;
static pthread_mutex_t dc_fmt_lock = PTHREAD_MUTEX_INITIALIZER;   /* leaf lock: never nests with gl_lock or gdi_lock */
static std::unordered_map<HDC, int> dc_format;
static uint32_t dc_format_live = 0;
extern "C" void tt_gl_dc_erase(HDC h)
{
    if (!h || !__atomic_load_n(&dc_format_live, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&dc_fmt_lock);
    dc_format.erase(h);
    __atomic_store_n(&dc_format_live, dc_format.empty() ? 0u : 1u, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&dc_fmt_lock);
}

static pthread_mutex_t driver_name_lock = PTHREAD_MUTEX_INITIALIZER;
static int driver_name_done;
void tt_set_driver_exe_name_path(const char *path)
{
    /* Mesa (OpenGL + Vulkan RADV/ANV/NVK) latches process name once under call_once, checking
     * MESA_PROCESS_NAME before program_invocation_name. Track Titania-injected values so child
     * processes update them to their own exe name while preserving any user-supplied override. */
    if (!path || !*path || __atomic_load_n(&driver_name_done, __ATOMIC_ACQUIRE)) return;
    pthread_mutex_lock(&driver_name_lock);
    if (!driver_name_done) {
        const char *cur_gm = getenv("allow_glsl_extension_directive_midshader");
        const char *auto_gm = getenv("TITANIA_AUTO_GLSL_MIDSHADER");
        if (auto_gm && !strcmp(auto_gm, "1")) {
            if (cur_gm && !strcmp(cur_gm, "true")) unsetenv("allow_glsl_extension_directive_midshader");
            unsetenv("TITANIA_AUTO_GLSL_MIDSHADER");
        }
        const char *e = getenv("TITANIA_GL_EXE_NAME");
        const char *cur_mesa = getenv("MESA_PROCESS_NAME");
        const char *auto_mesa = getenv("TITANIA_AUTO_MESA_NAME");
        bool own_mesa = !cur_mesa || (auto_mesa && !strcmp(cur_mesa, auto_mesa));
        const char *cur_zv = getenv("vk_zero_vram");
        const char *auto_zv = getenv("TITANIA_AUTO_ZERO_VRAM");
        bool own_zv = !cur_zv || (auto_zv && !strcmp(auto_zv, "1") && !strcmp(cur_zv, "true"));
        if (!e || strcmp(e, "0")) {
            char *p = strdup(path);
            if (p) {
                program_invocation_name = p;
                const char *sl = strrchr(p, '/');
                const char *bs = strrchr(p, '\\');
                const char *sep = (sl && bs) ? (sl > bs ? sl : bs) : (sl ? sl : bs);
                char *short_name = (char *)(sep ? sep + 1 : p);
                program_invocation_short_name = short_name;
                if (own_mesa) {
                    setenv("MESA_PROCESS_NAME", short_name, 1);
                    setenv("TITANIA_AUTO_MESA_NAME", short_name, 1);
                }
                /* Standalone PathOfExile*.exe / PathOfExile2*.exe miss Mesa's 00-mesa-defaults.conf
                 * rule (which only lists PathOfExileSteam.exe / PathOfExile_x64Steam.exe). */
                size_t len = strlen(short_name);
                bool is_poe = !strncasecmp(short_name, "PathOfExile", 11) &&
                              len >= 4 && !strcasecmp(short_name + len - 4, ".exe");
                if (is_poe) {
                    if (own_zv) {
                        setenv("vk_zero_vram", "true", 1);
                        setenv("TITANIA_AUTO_ZERO_VRAM", "1", 1);
                    }
                } else if (cur_zv && own_zv) {
                    unsetenv("vk_zero_vram");
                    unsetenv("TITANIA_AUTO_ZERO_VRAM");
                }
            }
        } else {
            if (cur_mesa && own_mesa) { unsetenv("MESA_PROCESS_NAME"); unsetenv("TITANIA_AUTO_MESA_NAME"); }
            if (cur_zv && own_zv) { unsetenv("vk_zero_vram"); unsetenv("TITANIA_AUTO_ZERO_VRAM"); }
        }
        __atomic_store_n(&driver_name_done, 1, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&driver_name_lock);
}
void tt_set_driver_exe_name(void)
{
    tt_set_driver_exe_name_path(tt_main_module ? tt_main_module->unix_path : NULL);
}
static void name_for_drivers() { tt_set_driver_exe_name(); }

static EGLConfig find_egl_config_on(EGLDisplay edpy, EGLint surf_type, int want_al, int dp, int st, int sm)
{
    if (edpy == EGL_NO_DISPLAY) return nullptr;
    EGLint a[] = { EGL_RENDERABLE_TYPE, EGL_OPENGL_BIT, EGL_SURFACE_TYPE, surf_type,
                   EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, want_al,
                   EGL_DEPTH_SIZE, dp, EGL_STENCIL_SIZE, st, EGL_SAMPLE_BUFFERS, sm ? 1 : 0, EGL_SAMPLES, sm,
                   EGL_NONE };
    EGLint total = 0;
    if (!h_eglChooseConfig(edpy, a, nullptr, 0, &total) || total <= 0) return nullptr;
    EGLConfig stack_cfgs[64];
    std::vector<EGLConfig> heap_cfgs;
    EGLConfig *cfgs = stack_cfgs;
    if (total > 64) {
        if (!tt::try_vec_grow(heap_cfgs, (size_t)total)) return nullptr;
        heap_cfgs.resize((size_t)total);
        cfgs = heap_cfgs.data();
    }
    EGLint n = 0;
    if (!h_eglChooseConfig(edpy, a, cfgs, total, &n)) return nullptr;
    for (int i = 0; i < n; i++) {
        EGLint r, al, d, s, sa;
        h_eglGetConfigAttrib(edpy, cfgs[i], EGL_RED_SIZE, &r);
        h_eglGetConfigAttrib(edpy, cfgs[i], EGL_ALPHA_SIZE, &al);
        h_eglGetConfigAttrib(edpy, cfgs[i], EGL_DEPTH_SIZE, &d);
        h_eglGetConfigAttrib(edpy, cfgs[i], EGL_STENCIL_SIZE, &s);
        h_eglGetConfigAttrib(edpy, cfgs[i], EGL_SAMPLES, &sa);
        if (r == 8 && al == want_al && d == dp && s == st && sa == sm) return cfgs[i];
    }
    return nullptr;
}
static EGLConfig find_egl_config(EGLint surf_type, int want_al, int dp, int st, int sm)
{
    return find_egl_config_on(dpy, surf_type, want_al, dp, st, sm);
}

static void build_formats()
{
    static const int ds[][2] = { { 24, 8 }, { 24, 0 }, { 16, 0 }, { 0, 0 } };
    static const int samples[] = { 0, 2, 4, 8 };
    /* On Wayland, offer opaque XRGB (alpha=0, direct scanout, never blends) first and RGBA (alpha=8,
     * destination alpha when explicitly requested) second, reporting each config's true alpha bits. */
    const int alphas_wl[2] = { 0, 8 }, alphas_sl[2] = { 8, 0 };
    const int *alphas = gl_wayland ? alphas_wl : alphas_sl;
    const int nalphas = gl_wayland ? 2 : 1;
    for (int ai = 0; ai < nalphas; ai++)
        for (int sm : samples)
            for (int dbl = 1; dbl >= 0; dbl--)
                for (auto &d : ds) {
                    int want_al = alphas[ai];
                    EGLConfig cfg = nullptr, pbuf_cfg = nullptr;
                    if (gl_wayland) {
                        cfg = find_egl_config(EGL_WINDOW_BIT | EGL_PBUFFER_BIT, want_al, d[0], d[1], sm);
                        if (cfg) pbuf_cfg = cfg;
                        else {
                            cfg = find_egl_config(EGL_WINDOW_BIT, want_al, d[0], d[1], sm);
                            if (cfg) pbuf_cfg = find_egl_config(EGL_PBUFFER_BIT, want_al, d[0], d[1], sm);
                        }
                    } else {
                        cfg = find_egl_config(EGL_PBUFFER_BIT, want_al, d[0], d[1], sm);
                        pbuf_cfg = cfg;
                    }
                    if (!cfg) continue;
                    EGLConfig sl_cfg = (pbuf_dpy == dpy) ? pbuf_cfg : find_egl_config_on(pbuf_dpy, EGL_PBUFFER_BIT, want_al, d[0], d[1], sm);
                    if (!sl_cfg && pbuf_dpy != dpy) sl_cfg = find_egl_config_on(pbuf_dpy, EGL_PBUFFER_BIT, 8, d[0], d[1], sm);
                    bool can_bmp = (!dbl && sm == 0 && (sl_cfg != nullptr || pbuf_cfg != nullptr));
                    if (!tt::try_vec_grow(fmts, fmts.size() + 1)) return;
                    fmts.push_back({ 32, 8, 8, 8, want_al, 16, 8, 0, want_al ? 24 : 0,
                                     d[0], d[1], sm, dbl != 0, can_bmp, can_bmp, gl_wayland, cfg, pbuf_cfg, sl_cfg });
                }
    /* 16-bit X1R5G5B5 single-buffered bitmap-capable pixel formats (backed by an 8-8-8-8 pbuffer). */
    for (auto &d : ds) {
        EGLConfig pcfg = find_egl_config(EGL_PBUFFER_BIT, 8, d[0], d[1], 0);
        if (!pcfg) pcfg = find_egl_config(EGL_PBUFFER_BIT, 0, d[0], d[1], 0);
        EGLConfig sl_cfg = (pbuf_dpy == dpy) ? pcfg : find_egl_config_on(pbuf_dpy, EGL_PBUFFER_BIT, 8, d[0], d[1], 0);
        if (!sl_cfg && pbuf_dpy != dpy) sl_cfg = find_egl_config_on(pbuf_dpy, EGL_PBUFFER_BIT, 0, d[0], d[1], 0);
        if (!pcfg && !sl_cfg) continue;
        if (!tt::try_vec_grow(fmts, fmts.size() + 1)) return;
        fmts.push_back({ 16, 5, 5, 5, 0, 10, 5, 0, 0, d[0], d[1], 0, false, true, true, false, pcfg ? pcfg : sl_cfg, pcfg, sl_cfg });
    }
}

struct kmt_sync_obj;
extern bool tt_kmt_resolve_vk_semaphore(HANDLE handle, const WCHAR *name, bool nt_handle, int *out_fd,
                                        bool *out_sw_sem, std::shared_ptr<kmt_sync_obj> *out_sync,
                                        bool *out_is_timeline = nullptr);
extern void tt_kmt_sync_signal(const std::shared_ptr<kmt_sync_obj> &sync, uint64_t value, bool allow_rewind = false);
extern int tt_kmt_sync_wait(const std::shared_ptr<kmt_sync_obj> *syncs, const uint64_t *values, uint32_t count,
                            bool wait_any, uint64_t timeout_ns, bool consume_binary = false);

struct gl_share_group {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    int creating = 0;   /* threads in eglCreateContext with a context of the group (gl_lock) */
    std::vector<std::pair<EGLDisplay, EGLContext>> late;   /* contexts to destroy when they are done (gl_lock) */
    bool has_objects = false;
    uintptr_t next_sync = 1;
    GLuint next_core_legacy_id = 1;
    GLuint next_sw_sem_id = 1;
    std::unordered_map<uintptr_t, GLsync> syncs;
    std::unordered_set<GLuint> gen_rbos;
    std::unordered_map<GLuint, GLuint> ext_rbo_map;
    bool has_ext_rbos = false;
    std::unordered_set<GLuint> sw_sems_gen;
    std::unordered_set<GLuint> sw_sems_live;
    std::unordered_map<GLuint, std::shared_ptr<kmt_sync_obj>> sw_sem_syncs;
    ~gl_share_group() { pthread_mutex_destroy(&lock); }
};
struct gl_state_snap {
    uint32_t mask = 0;
    bool en_depth_test = false, en_cull_face = false, en_blend = false, en_scissor_test = false;
    bool en_stencil_test = false, en_alpha_test = false, en_lighting = false, en_normalize = false;
    bool en_fog = false, en_dither = true, en_texture_2d = false;
    GLint depth_func = GL_LESS;
    GLboolean depth_writemask = GL_TRUE;
    GLdouble depth_clear = 1.0;
    GLfloat clear_color[4] = { 0, 0, 0, 0 };
    GLboolean color_mask[4] = { GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE };
    GLint viewport[4] = { 0, 0, 0, 0 };
    GLint hint_persp = GL_DONT_CARE, hint_point = GL_DONT_CARE, hint_line = GL_DONT_CARE;
    GLint hint_poly = GL_DONT_CARE, hint_fog = GL_DONT_CARE, hint_ms_nv = GL_DONT_CARE;
    bool has_hint_ms_nv = false;
    GLint shade_model = GL_SMOOTH;
    GLfloat light_ambient[4] = { 0.2f, 0.2f, 0.2f, 1.0f };
    GLint light_two_side = 0;
};

struct glctx;
static __thread glctx *cur_ctx;
static __thread HDC cur_dc, cur_rdc;
static __thread bool temp_swap_bound;

static GLenum (*real_glGetError)(void);
static const GLubyte *(*real_glGetString)(GLenum);
static const GLubyte *(*real_glGetStringi)(GLenum, GLuint);
static void (*real_glGetIntegerv)(GLenum, GLint *);
static void (*real_glGetInteger64v)(GLenum, int64_t *);
static void (*real_glGetBooleanv)(GLenum, GLboolean *);
static void (*real_glGetFloatv)(GLenum, GLfloat *);
static void (*real_glGetDoublev)(GLenum, GLdouble *);
static void (*real_glGetUnsignedBytevEXT)(GLenum, GLubyte *);
static void (*real_glGetIntegeri_v)(GLenum, GLuint, GLint *);
static void (*real_glGetInteger64i_v)(GLenum, GLuint, int64_t *);
static void (*real_glGetBooleani_v)(GLenum, GLuint, GLboolean *);
static void (*real_glGetFloati_v)(GLenum, GLuint, GLfloat *);
static void (*real_glGetDoublei_v)(GLenum, GLuint, GLdouble *);
static void (*real_glGetUnsignedBytei_vEXT)(GLenum, GLuint, GLubyte *);
static void (*real_glClear)(GLbitfield);
static void (*real_glFinish)(void);
static void (*real_glFlush)(void);
static void (*real_glReadPixels)(GLint, GLint, GLsizei, GLsizei, GLenum, GLenum, GLvoid *);
static void (*real_glGenFramebuffers)(GLsizei, GLuint *);
static void (*real_glGenFramebuffersEXT)(GLsizei, GLuint *);
static void (*real_glCreateFramebuffers)(GLsizei, GLuint *);
static void (*real_glDeleteFramebuffers)(GLsizei, const GLuint *);
static void (*real_glDeleteFramebuffersEXT)(GLsizei, const GLuint *);
static void (*real_glBindFramebuffer)(GLenum, GLuint);
static void (*real_glBindFramebufferEXT)(GLenum, GLuint);
static void (*real_glGenRenderbuffers)(GLsizei, GLuint *);
static void (*real_glGenRenderbuffersEXT)(GLsizei, GLuint *);
static void (*real_glCreateRenderbuffers)(GLsizei, GLuint *);
static void (*real_glDeleteRenderbuffers)(GLsizei, const GLuint *);
static void (*real_glDeleteRenderbuffersEXT)(GLsizei, const GLuint *);
static void (*real_glBindRenderbuffer)(GLenum, GLuint);
static void (*real_glBindRenderbufferEXT)(GLenum, GLuint);
static void (*real_glGenBuffers)(GLsizei, GLuint *);
static void (*real_glGenBuffersARB)(GLsizei, GLuint *);
static void (*real_glCreateBuffers)(GLsizei, GLuint *);
static void (*real_glBindBuffer)(GLenum, GLuint);
static void (*real_glBindBufferARB)(GLenum, GLuint);
static void (*real_glGenTextures)(GLsizei, GLuint *);
static void (*real_glGenTexturesEXT)(GLsizei, GLuint *);
static void (*real_glCreateTextures)(GLenum, GLsizei, GLuint *);
static void (*real_glBindTexture)(GLenum, GLuint);
static void (*real_glBindTextureEXT)(GLenum, GLuint);
static void (*real_glGenSamplers)(GLsizei, GLuint *);
static void (*real_glCreateSamplers)(GLsizei, GLuint *);
static void (*real_glBindSampler)(GLuint, GLuint);
static GLuint (*real_glGenLists)(GLsizei);
static void (*real_glNewList)(GLuint, GLenum);
static void (*real_glGenProgramsARB)(GLsizei, GLuint *);
static void (*real_glBindProgramARB)(GLenum, GLuint);
static void (*real_glProgramStringARB)(GLenum, GLenum, GLsizei, const void *);
static void (*real_glDeleteProgramsARB)(GLsizei, const GLuint *);
static GLuint (*real_glGenFragmentShadersATI)(GLuint);
static void (*real_glBindFragmentShaderATI)(GLuint);
static void (*real_glDeleteFragmentShaderATI)(GLuint);
static GLuint (*real_glCreateProgram)(void);
static GLhandleARB (*real_glCreateProgramObjectARB)(void);
static GLuint (*real_glCreateShader)(GLenum);
static GLhandleARB (*real_glCreateShaderObjectARB)(GLenum);
static GLuint (*real_glCreateShaderProgramv)(GLenum, GLsizei, const GLchar *const *);
static void (*real_glCreateMemoryObjectsEXT)(GLsizei, GLuint *);
static void (*real_glGenSemaphoresEXT)(GLsizei, GLuint *);
static void (*real_glDeleteSemaphoresEXT)(GLsizei, const GLuint *);
static GLboolean (*real_glIsSemaphoreEXT)(GLuint);
static void (*real_glWaitSemaphoreEXT)(GLuint, GLuint, const GLuint *, GLuint, const GLuint *, const GLenum *);
static void (*real_glSignalSemaphoreEXT)(GLuint, GLuint, const GLuint *, GLuint, const GLuint *, const GLenum *);
static void (*real_glReadBuffer)(GLenum);
static void (*real_glDrawBuffer)(GLenum);
static void (*real_glDrawBuffers)(GLsizei, const GLenum *);
static void (*real_glDrawBuffersARB)(GLsizei, const GLenum *);
static void (*real_glCopyPixels)(GLint, GLint, GLsizei, GLsizei, GLenum);
static void (*real_glBlitFramebuffer)(GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLbitfield, GLenum);
static void (*real_glBlitFramebufferEXT)(GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLint, GLbitfield, GLenum);
static void (*real_glCopyTexImage1D)(GLenum, GLint, GLenum, GLint, GLint, GLsizei, GLint);
static void (*real_glCopyTexImage2D)(GLenum, GLint, GLenum, GLint, GLint, GLsizei, GLsizei, GLint);
static void (*real_glCopyTexSubImage1D)(GLenum, GLint, GLint, GLint, GLint, GLsizei);
static void (*real_glCopyTexSubImage2D)(GLenum, GLint, GLint, GLint, GLint, GLint, GLsizei, GLsizei);
static void (*real_glCopyTexSubImage3D)(GLenum, GLint, GLint, GLint, GLint, GLint, GLint, GLsizei, GLsizei);
static void (*real_glNamedFramebufferReadBuffer)(GLuint, GLenum);
static void (*real_glNamedFramebufferDrawBuffer)(GLuint, GLenum);
static void (*real_glNamedFramebufferDrawBuffers)(GLuint, GLsizei, const GLenum *);
static void (*real_glGetFramebufferParameteriv)(GLenum, GLenum, GLint *);
static void (*real_glGetNamedFramebufferParameteriv)(GLuint, GLenum, GLint *);
static GLsync (*real_glFenceSync)(GLenum, GLbitfield);
static GLboolean (*real_glIsSync)(GLsync);
static void (*real_glDeleteSync)(GLsync);
static GLenum (*real_glClientWaitSync)(GLsync, GLbitfield, GLuint64);
static void (*real_glWaitSync)(GLsync, GLbitfield, GLuint64);
static void (*real_glGetSynciv)(GLsync, GLenum, GLsizei, GLsizei *, GLint *);

static bool gl_ctx_has_win32_mem_ext();
static void gl_mark_shared_obj();
static void gl_record_fbos(GLsizei n, const GLuint *ids);
static bool gl_erase_fbos(GLsizei n, const GLuint *ids);
static bool gl_has_fbo(GLuint id);
static GLuint gl_ext_fbo_real(GLuint id, bool create);
static GLuint gl_bind_fbo_ext(GLuint fb);
static void gl_record_rbos(GLsizei n, const GLuint *ids);
static bool gl_erase_rbos(GLsizei n, const GLuint *ids);
static bool gl_bind_rbo(GLuint rb, GLuint *out_real);
static GLuint gl_bind_rbo_ext(GLuint rb);
static GLuint gl_alloc_core_legacy_id(GLuint count);
static void gl_bmp_mark_dirty();
static void gl_bmp_on_flush();
static void gl_bmp_before_readpixels();
static bool gl_ctx_is_peer();
static void gl_sync_peer_if_needed();
static bool gl_ctx_clamp_version(GLenum pname, GLint *p);
static bool gl_override_state_int(GLenum pname, GLint *out);
static bool gl_is_wl_single_buf(bool is_read = false);
static GLint gl_fbo_binding(bool is_read);
static bool gl_ctx_is_core();
static void gl_sb_set_draw(GLenum mode);
static void gl_sb_set_read(GLenum mode);
static void gl_set_pending_error(GLenum err);
static GLenum gl_take_pending_error();
static void gl_present_single_buf();
static void gl_drain_cross_swap_if_pending();
static GLsync gl_sync_add(GLsync real_s);
static GLsync gl_sync_lookup(GLsync guest_s, bool erase);
static void gl_mark_front_exch(bool read_too);
static void gl_mark_front_exch_if_default_read();
static inline bool gl_mode_uses_front(GLenum mode)
{
    return mode == GL_FRONT || mode == GL_FRONT_LEFT || mode == GL_FRONT_RIGHT ||
           mode == GL_LEFT || mode == GL_RIGHT || mode == GL_FRONT_AND_BACK;
}

static GLenum wrap_glGetError(void)
{
    if (!cur_ctx) return GL_INVALID_OPERATION;
    auto fn = __atomic_load_n(&real_glGetError, __ATOMIC_ACQUIRE);
    GLenum drv = fn ? fn() : GL_NO_ERROR;
    if (drv != GL_NO_ERROR) return drv;
    return gl_take_pending_error();
}
static void gl_ensure_extra_exts();
static int gl_extra_ext_count();
static const GLubyte *gl_extra_ext_str(const GLubyte *base);
static const GLubyte *gl_extra_ext_at(GLuint index);
static const GLubyte *gl_stage_guest_str(const GLubyte *src);
static const GLubyte *wrap_glGetString(GLenum name)
{
    auto fn = __atomic_load_n(&real_glGetString, __ATOMIC_ACQUIRE);
    const GLubyte *res = fn ? fn(name) : nullptr;
    if (name == 0x1F03 /* GL_EXTENSIONS */ && res && cur_ctx) return gl_extra_ext_str(res);
    return gl_stage_guest_str(res);
}
static const GLubyte *wrap_glGetStringi(GLenum name, GLuint index)
{
    if (name == 0x1F03 /* GL_EXTENSIONS */ && cur_ctx) {
        if (const GLubyte *ex = gl_extra_ext_at(index)) return ex;
    }
    auto fn = __atomic_load_n(&real_glGetStringi, __ATOMIC_ACQUIRE);
    return gl_stage_guest_str(fn ? fn(name, index) : nullptr);
}
static GLenum gl_drain_drv_errors()
{
    auto get_err = __atomic_load_n(&real_glGetError, __ATOMIC_ACQUIRE);
    if (!get_err) return GL_NO_ERROR;
    GLenum first = GL_NO_ERROR;
    for (int i = 0; i < 8; i++) {
        GLenum e = get_err();
        if (e == GL_NO_ERROR) break;
        if (first == GL_NO_ERROR) first = e;
        gl_set_pending_error(e);
    }
    return first;
}
static void gl_import_mem_win32(GLuint memory, GLuint64 size, GLenum handleType, void *handle, const void *name)
{
    if (!cur_ctx) return;
    bool is_nt = false;
    switch (handleType) {
    case 0x9587 /* GL_HANDLE_TYPE_OPAQUE_WIN32_EXT */:
    case 0x9589 /* GL_HANDLE_TYPE_D3D12_TILEPOOL_EXT */:
    case 0x958A /* GL_HANDLE_TYPE_D3D12_RESOURCE_EXT */:
    case 0x958B /* GL_HANDLE_TYPE_D3D11_IMAGE_EXT */:
        is_nt = true; break;
    case 0x9588 /* GL_HANDLE_TYPE_OPAQUE_WIN32_KMT_EXT */:
    case 0x958C /* GL_HANDLE_TYPE_D3D11_IMAGE_KMT_EXT */:
        is_nt = false; break;
    default:
        gl_set_pending_error(GL_INVALID_ENUM); return;
    }
    if (!memory) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    auto imp_fd = __atomic_load_n(&p_glImportMemoryFdEXT, __ATOMIC_ACQUIRE);
    if (!imp_fd || (void *)imp_fd == (void *)gl_noop) { gl_set_pending_error(GL_INVALID_OPERATION); return; }
    /* Mesa's _mesa_ImportMemoryFdEXT returns silently without closing fd if memory was not created. */
    auto is_mem = __atomic_load_n(&p_glIsMemoryObjectEXT, __ATOMIC_ACQUIRE);
    if (is_mem && (void *)is_mem != (void *)gl_noop) {
        GLboolean ok;
        { tt::NoSuspend ns; ok = is_mem(memory); }
        if (!ok) { gl_set_pending_error(GL_INVALID_OPERATION); return; }
    }
    int fd = tt_kmt_dup_vk_memory_fd(handle, (const WCHAR *)name, is_nt, nullptr, nullptr);
    if (fd < 0) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    GLenum err;
    {
        tt::NoSuspend ns;
        gl_drain_drv_errors();
        imp_fd(memory, size, 0x9586 /* GL_HANDLE_TYPE_OPAQUE_FD_EXT */, fd);
        err = gl_drain_drv_errors();
    }
    if (err != GL_NO_ERROR) close(fd);
}
static void wrap_glImportMemoryWin32HandleEXT(GLuint memory, GLuint64 size, GLenum handleType, void *handle)
{
    gl_import_mem_win32(memory, size, handleType, handle, nullptr);
}
static void wrap_glImportMemoryWin32NameEXT(GLuint memory, GLuint64 size, GLenum handleType, const void *name)
{
    gl_import_mem_win32(memory, size, handleType, nullptr, name);
}
static bool gl_ctx_sw_sem();
static void gl_sw_sem_gen(GLsizei n, GLuint *ids);
static void gl_sw_sem_bind(GLuint id, std::shared_ptr<kmt_sync_obj> sync = nullptr);
static bool gl_sw_sem_del(GLsizei n, const GLuint *ids);
static GLboolean gl_sw_sem_is(GLuint id);
static std::shared_ptr<kmt_sync_obj> gl_sw_sem_sync(GLuint id);
static void gl_import_sem_win32(GLuint semaphore, GLenum handleType, void *handle, const void *name)
{
    if (!cur_ctx) return;
    bool is_nt = false;
    switch (handleType) {
    case 0x9587 /* GL_HANDLE_TYPE_OPAQUE_WIN32_EXT */:
    case 0x958D /* GL_HANDLE_TYPE_D3D12_FENCE_EXT */:
        is_nt = true; break;
    case 0x9588 /* GL_HANDLE_TYPE_OPAQUE_WIN32_KMT_EXT */:
        is_nt = false; break;
    default:
        gl_set_pending_error(GL_INVALID_ENUM); return;
    }
    if (!semaphore) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    bool is_sw_sem = false;
    int fd = -1;
    std::shared_ptr<kmt_sync_obj> sync;
    if (!tt_kmt_resolve_vk_semaphore(handle, (const WCHAR *)name, is_nt, &fd, &is_sw_sem, &sync)) {
        gl_set_pending_error(GL_INVALID_VALUE); return;
    }
    if (gl_ctx_sw_sem() || is_sw_sem) {
        if (fd >= 0) close(fd);
        gl_sw_sem_bind(semaphore, std::move(sync));
        return;
    }
    auto imp_fd = __atomic_load_n(&p_glImportSemaphoreFdEXT, __ATOMIC_ACQUIRE);
    if (!imp_fd || (void *)imp_fd == (void *)gl_noop) { close(fd); gl_set_pending_error(GL_INVALID_OPERATION); return; }
    /* Mesa's _mesa_ImportSemaphoreFdEXT returns silently without closing fd if semaphore was not generated. */
    auto is_sem = __atomic_load_n(&real_glIsSemaphoreEXT, __ATOMIC_ACQUIRE);
    GLenum err = GL_NO_ERROR;
    {
        tt::NoSuspend ns;
        if (is_sem && (void *)is_sem != (void *)gl_noop && !is_sem(semaphore)) {
            close(fd);
            gl_set_pending_error(GL_INVALID_OPERATION);
            return;
        }
        gl_drain_drv_errors();
        imp_fd(semaphore, 0x9586 /* GL_HANDLE_TYPE_OPAQUE_FD_EXT */, fd);
        err = gl_drain_drv_errors();
    }
    if (err != GL_NO_ERROR) close(fd);
}
static void wrap_glImportSemaphoreWin32HandleEXT(GLuint semaphore, GLenum handleType, void *handle)
{
    gl_import_sem_win32(semaphore, handleType, handle, nullptr);
}
static void wrap_glImportSemaphoreWin32NameEXT(GLuint semaphore, GLenum handleType, const void *name)
{
    gl_import_sem_win32(semaphore, handleType, nullptr, name);
}
static inline bool is_win32_mem_enum(GLenum pname) { return pname == 0x9599 /* GL_DEVICE_LUID_EXT */ || pname == 0x959A /* GL_DEVICE_NODE_MASK_EXT */; }
extern void tt_display_primary_luid(DWORD *low, LONG *high);   /* display.cpp */
template <typename T, bool IsBool = false>
static bool gl_get_win32_mem_param(GLenum pname, bool indexed, GLuint index, T *p)
{
    if (!is_win32_mem_enum(pname) || !gl_ctx_has_win32_mem_ext()) return false;
    if (indexed && index != 0) {
        gl_set_pending_error(GL_INVALID_VALUE);
        return true;
    }
    if (!p) return true;
    if (pname == 0x959A /* GL_DEVICE_NODE_MASK_EXT */) {
        T val = IsBool ? (T)GL_TRUE : (T)1;
        (void)tt_poke_copy(p, &val, sizeof val);
        return true;
    }
    DWORD lo = 0;
    LONG hi = 0;
    tt_display_primary_luid(&lo, &hi);
    uint8_t luid[8];
    memcpy(luid, &lo, 4);
    memcpy(luid + 4, &hi, 4);
    if constexpr (IsBool) {
        GLboolean b[8];
        for (int i = 0; i < 8; i++) b[i] = luid[i] ? GL_TRUE : GL_FALSE;
        (void)tt_poke_copy(p, b, sizeof b);
    } else if constexpr (sizeof(T) == 1) {
        (void)tt_poke_copy(p, luid, sizeof luid);
    } else {
        T vals[8];
        for (int i = 0; i < 8; i++) vals[i] = (T)luid[i];
        (void)tt_poke_copy(p, vals, sizeof vals);
    }
    return true;
}
static void wrap_glGetIntegerv(GLenum pname, GLint *p)
{
    GLint ov = 0;
    if (p && gl_override_state_int(pname, &ov)) {
        if (!tt_mem_writable(p, sizeof ov) || !tt_poke_copy(p, &ov, sizeof ov)) gl_set_pending_error(GL_INVALID_VALUE);
        return;
    }
    if (gl_get_win32_mem_param<GLint>(pname, false, 0, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) ? 0 : pname, p);
    if (p && pname == 0x821D /* GL_NUM_EXTENSIONS */ && cur_ctx) {
        GLint v = 0;
        if (tt_peek_copy(&v, p, sizeof v)) {
            v += gl_extra_ext_count();
            (void)tt_poke_copy(p, &v, sizeof v);
        }
    }
    if (p && (pname == 0x821B /* GL_MAJOR_VERSION */ || pname == 0x821C /* GL_MINOR_VERSION */)) {
        GLint v = 0;
        if (tt_peek_copy(&v, p, sizeof v) && gl_ctx_clamp_version(pname, &v))
            (void)tt_poke_copy(p, &v, sizeof v);
    }
}
static void wrap_glGetInteger64v(GLenum pname, int64_t *p)
{
    GLint ov = 0;
    if (p && gl_override_state_int(pname, &ov)) {
        int64_t v = ov;
        if (!tt_mem_writable(p, sizeof v) || !tt_poke_copy(p, &v, sizeof v)) gl_set_pending_error(GL_INVALID_VALUE);
        return;
    }
    if (gl_get_win32_mem_param<int64_t>(pname, false, 0, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetInteger64v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) ? 0 : pname, p);
}
static void wrap_glGetBooleanv(GLenum pname, GLboolean *p)
{
    GLint ov = 0;
    if (p && gl_override_state_int(pname, &ov)) {
        GLboolean v = ov ? GL_TRUE : GL_FALSE;
        if (!tt_mem_writable(p, sizeof v) || !tt_poke_copy(p, &v, sizeof v)) gl_set_pending_error(GL_INVALID_VALUE);
        return;
    }
    if (gl_get_win32_mem_param<GLboolean, true>(pname, false, 0, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetBooleanv, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) ? 0 : pname, p);
}
static void wrap_glGetFloatv(GLenum pname, GLfloat *p)
{
    GLint ov = 0;
    if (p && gl_override_state_int(pname, &ov)) {
        GLfloat v = (GLfloat)ov;
        if (!tt_mem_writable(p, sizeof v) || !tt_poke_copy(p, &v, sizeof v)) gl_set_pending_error(GL_INVALID_VALUE);
        return;
    }
    if (gl_get_win32_mem_param<GLfloat>(pname, false, 0, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetFloatv, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) ? 0 : pname, p);
}
static void wrap_glGetDoublev(GLenum pname, GLdouble *p)
{
    GLint ov = 0;
    if (p && gl_override_state_int(pname, &ov)) {
        GLdouble v = (GLdouble)ov;
        if (!tt_mem_writable(p, sizeof v) || !tt_poke_copy(p, &v, sizeof v)) gl_set_pending_error(GL_INVALID_VALUE);
        return;
    }
    if (gl_get_win32_mem_param<GLdouble>(pname, false, 0, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetDoublev, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) ? 0 : pname, p);
}
static void wrap_glGetFramebufferParameteriv(GLenum target, GLenum pname, GLint *params)
{
    if (params && !tt_mem_writable(params, sizeof *params)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetFramebufferParameteriv, __ATOMIC_ACQUIRE)(target, pname, params);
    if (params && pname == 0x0C32 /* GL_DOUBLEBUFFER */ &&
        (target == GL_FRAMEBUFFER || target == GL_DRAW_FRAMEBUFFER || target == GL_READ_FRAMEBUFFER)) {
        GLint v = 0;
        if (tt_peek_copy(&v, params, sizeof v) && v == GL_TRUE) {
            bool is_read = (target == GL_READ_FRAMEBUFFER);
            if (gl_is_wl_single_buf(is_read) && gl_fbo_binding(is_read) == 0) {
                v = GL_FALSE;
                (void)tt_poke_copy(params, &v, sizeof v);
            }
        }
    }
}
static void wrap_glGetNamedFramebufferParameteriv(GLuint fb, GLenum pname, GLint *params)
{
    if (params && !tt_mem_writable(params, sizeof *params)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetNamedFramebufferParameteriv, __ATOMIC_ACQUIRE)(fb, pname, params);
    if (params && fb == 0 && pname == 0x0C32 /* GL_DOUBLEBUFFER */ && gl_is_wl_single_buf(false)) {
        GLint v = GL_FALSE;
        (void)tt_poke_copy(params, &v, sizeof v);
    }
}
static void wrap_glGetUnsignedBytevEXT(GLenum pname, GLubyte *p)
{
    if (gl_get_win32_mem_param<GLubyte>(pname, false, 0, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetUnsignedBytevEXT, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) ? 0 : pname, p);
}
static void wrap_glGetIntegeri_v(GLenum target, GLuint index, GLint *p)
{
    if (gl_get_win32_mem_param<GLint>(target, true, index, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetIntegeri_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) ? 0 : target, index, p);
}
static void wrap_glGetInteger64i_v(GLenum target, GLuint index, int64_t *p)
{
    if (gl_get_win32_mem_param<int64_t>(target, true, index, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetInteger64i_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) ? 0 : target, index, p);
}
static void wrap_glGetBooleani_v(GLenum target, GLuint index, GLboolean *p)
{
    if (gl_get_win32_mem_param<GLboolean, true>(target, true, index, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetBooleani_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) ? 0 : target, index, p);
}
static void wrap_glGetFloati_v(GLenum target, GLuint index, GLfloat *p)
{
    if (gl_get_win32_mem_param<GLfloat>(target, true, index, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetFloati_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) ? 0 : target, index, p);
}
static void wrap_glGetDoublei_v(GLenum target, GLuint index, GLdouble *p)
{
    if (gl_get_win32_mem_param<GLdouble>(target, true, index, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetDoublei_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) ? 0 : target, index, p);
}
static void wrap_glGetUnsignedBytei_vEXT(GLenum target, GLuint index, GLubyte *p)
{
    if (gl_get_win32_mem_param<GLubyte>(target, true, index, p)) return;
    if (p && !tt_mem_writable(p, sizeof *p)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    __atomic_load_n(&real_glGetUnsignedBytei_vEXT, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) ? 0 : target, index, p);
}

static void wrap_glClear(GLbitfield mask)
{
    if (cur_ctx) gl_drain_cross_swap_if_pending();
    { tt::NoSuspend ns; __atomic_load_n(&real_glClear, __ATOMIC_ACQUIRE)(mask); }
    if (cur_ctx) gl_bmp_mark_dirty();
}
static bool gl_skip_wl_pbuf_flush();
static void wrap_glFinish(void)
{
    if (!gl_skip_wl_pbuf_flush()) __atomic_load_n(&real_glFinish, __ATOMIC_ACQUIRE)();
    if (cur_ctx) {
        gl_bmp_on_flush();
        gl_present_single_buf();
        gl_drain_cross_swap_if_pending();
    }
}
static void wrap_glFlush(void)
{
    if (!gl_skip_wl_pbuf_flush()) { tt::NoSuspend ns; __atomic_load_n(&real_glFlush, __ATOMIC_ACQUIRE)(); }
    if (cur_ctx) {
        gl_bmp_on_flush();
        gl_present_single_buf();
        gl_drain_cross_swap_if_pending();
    }
}
static void wrap_glReadPixels(GLint x, GLint y, GLsizei w, GLsizei h, GLenum fmt, GLenum type, GLvoid *px)
{
    if (cur_ctx) {
        gl_mark_front_exch(true);
        gl_bmp_before_readpixels();
        gl_sync_peer_if_needed();
    }
    __atomic_load_n(&real_glReadPixels, __ATOMIC_ACQUIRE)(x, y, w, h, fmt, type, px);
}
static void wrap_glCopyPixels(GLint x, GLint y, GLsizei w, GLsizei h, GLenum type)
{
    if (cur_ctx) gl_mark_front_exch(true);
    __atomic_load_n(&real_glCopyPixels, __ATOMIC_ACQUIRE)(x, y, w, h, type);
}
static void wrap_glBlitFramebuffer(GLint sx0, GLint sy0, GLint sx1, GLint sy1, GLint dx0, GLint dy0, GLint dx1, GLint dy1, GLbitfield mask, GLenum filter)
{
    gl_mark_front_exch_if_default_read();
    __atomic_load_n(&real_glBlitFramebuffer, __ATOMIC_ACQUIRE)(sx0, sy0, sx1, sy1, dx0, dy0, dx1, dy1, mask, filter);
}
static void wrap_glBlitFramebufferEXT(GLint sx0, GLint sy0, GLint sx1, GLint sy1, GLint dx0, GLint dy0, GLint dx1, GLint dy1, GLbitfield mask, GLenum filter)
{
    gl_mark_front_exch_if_default_read();
    __atomic_load_n(&real_glBlitFramebufferEXT, __ATOMIC_ACQUIRE)(sx0, sy0, sx1, sy1, dx0, dy0, dx1, dy1, mask, filter);
}
static void wrap_glCopyTexImage1D(GLenum target, GLint level, GLenum ifmt, GLint x, GLint y, GLsizei w, GLint border)
{
    gl_mark_front_exch_if_default_read();
    __atomic_load_n(&real_glCopyTexImage1D, __ATOMIC_ACQUIRE)(target, level, ifmt, x, y, w, border);
}
static void wrap_glCopyTexImage2D(GLenum target, GLint level, GLenum ifmt, GLint x, GLint y, GLsizei w, GLsizei h, GLint border)
{
    gl_mark_front_exch_if_default_read();
    __atomic_load_n(&real_glCopyTexImage2D, __ATOMIC_ACQUIRE)(target, level, ifmt, x, y, w, h, border);
}
static void wrap_glCopyTexSubImage1D(GLenum target, GLint level, GLint xoff, GLint x, GLint y, GLsizei w)
{
    gl_mark_front_exch_if_default_read();
    __atomic_load_n(&real_glCopyTexSubImage1D, __ATOMIC_ACQUIRE)(target, level, xoff, x, y, w);
}
static void wrap_glCopyTexSubImage2D(GLenum target, GLint level, GLint xoff, GLint yoff, GLint x, GLint y, GLsizei w, GLsizei h)
{
    gl_mark_front_exch_if_default_read();
    __atomic_load_n(&real_glCopyTexSubImage2D, __ATOMIC_ACQUIRE)(target, level, xoff, yoff, x, y, w, h);
}
static void wrap_glCopyTexSubImage3D(GLenum target, GLint level, GLint xoff, GLint yoff, GLint zoff, GLint x, GLint y, GLsizei w, GLsizei h)
{
    gl_mark_front_exch_if_default_read();
    __atomic_load_n(&real_glCopyTexSubImage3D, __ATOMIC_ACQUIRE)(target, level, xoff, yoff, zoff, x, y, w, h);
}
static void wrap_glNamedFramebufferReadBuffer(GLuint fb, GLenum mode)
{
    if (cur_ctx && fb == 0 && gl_mode_uses_front(mode)) gl_mark_front_exch(true);
    __atomic_load_n(&real_glNamedFramebufferReadBuffer, __ATOMIC_ACQUIRE)(fb, mode);
}
static void wrap_glNamedFramebufferDrawBuffer(GLuint fb, GLenum mode)
{
    if (cur_ctx && fb == 0 && gl_mode_uses_front(mode)) gl_mark_front_exch(false);
    __atomic_load_n(&real_glNamedFramebufferDrawBuffer, __ATOMIC_ACQUIRE)(fb, mode);
}
static void wrap_glNamedFramebufferDrawBuffers(GLuint fb, GLsizei n, const GLenum *bufs)
{
    if (n > 0 && bufs) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(GLenum), &bytes) || !tt_mem_readable(bufs, bytes)) {
            gl_set_pending_error(GL_INVALID_VALUE);
            return;
        }
        if (cur_ctx && fb == 0) {
            for (GLsizei i = 0; i < n; i++) {
                uint32_t b = 0;
                if (tt_peek_u32(bufs + i, &b) && gl_mode_uses_front((GLenum)b)) { gl_mark_front_exch(false); break; }
            }
        }
    }
    __atomic_load_n(&real_glNamedFramebufferDrawBuffers, __ATOMIC_ACQUIRE)(fb, n, bufs);
}
static void wrap_glReadBuffer(GLenum mode)
{
    if (cur_ctx && gl_mode_uses_front(mode)) gl_mark_front_exch(true);
    if (gl_is_wl_single_buf(true) && gl_fbo_binding(true) == 0) {
        if (mode == GL_NONE || mode == GL_FRONT || mode == GL_FRONT_LEFT || mode == GL_LEFT) {
            gl_sb_set_read(mode);
            __atomic_load_n(&real_glReadBuffer, __ATOMIC_ACQUIRE)(mode == GL_NONE ? GL_NONE : GL_BACK);
            return;
        }
        if (mode == GL_BACK || mode == GL_BACK_LEFT || mode == GL_BACK_RIGHT || mode == GL_RIGHT ||
            mode == GL_FRONT_RIGHT || mode == GL_FRONT_AND_BACK) {
            gl_set_pending_error(GL_INVALID_OPERATION);
            return;
        }
    }
    if (mode == GL_BACK && gl_ctx_is_peer()) mode = GL_FRONT;
    __atomic_load_n(&real_glReadBuffer, __ATOMIC_ACQUIRE)(mode);
}
static void wrap_glDrawBuffer(GLenum mode)
{
    if (cur_ctx && gl_mode_uses_front(mode)) gl_mark_front_exch(false);
    if (gl_is_wl_single_buf(false) && gl_fbo_binding(false) == 0) {
        if (mode == GL_NONE || mode == GL_FRONT || mode == GL_FRONT_LEFT || mode == GL_LEFT || mode == GL_FRONT_AND_BACK) {
            gl_sb_set_draw(mode);
            __atomic_load_n(&real_glDrawBuffer, __ATOMIC_ACQUIRE)(mode == GL_NONE ? GL_NONE : GL_BACK);
            return;
        }
        if (mode == GL_BACK || mode == GL_BACK_LEFT || mode == GL_BACK_RIGHT || mode == GL_RIGHT || mode == GL_FRONT_RIGHT) {
            gl_set_pending_error(GL_INVALID_OPERATION);
            return;
        }
    }
    if (mode == GL_BACK && gl_ctx_is_peer()) mode = GL_FRONT;
    __atomic_load_n(&real_glDrawBuffer, __ATOMIC_ACQUIRE)(mode);
}
static void gl_draw_buffers_common(GLsizei n, const GLenum *bufs, void (*fn)(GLsizei, const GLenum *))
{
    if (gl_is_wl_single_buf(false) && gl_fbo_binding(false) == 0 && n >= 0) {
        auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
        GLint max_db = 8;
        if (get_iv) get_iv(GL_MAX_DRAW_BUFFERS, &max_db);
        GLenum snap[32], mapped[32];   /* (OpenGL names 32 colour buffers) */
        if (n > std::min(max_db, 32)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
        if (n == 0) {
            gl_sb_set_draw(GL_NONE);
            fn(0, bufs);
            return;
        }
        size_t bytes = (size_t)n * sizeof(GLenum);
        if (!bufs || !tt_mem_readable(bufs, bytes) || !tt_peek_copy(snap, bufs, bytes)) {
            gl_set_pending_error(GL_INVALID_VALUE);
            return;
        }
        int front_cnt = 0;
        for (GLsizei i = 0; i < n; i++) {
            GLenum b = snap[i];
            if (b == GL_NONE) continue;
            if (b == GL_FRONT_LEFT) { front_cnt++; continue; }
            if (b == GL_BACK_LEFT || b == GL_FRONT_RIGHT || b == GL_BACK_RIGHT) {
                gl_set_pending_error(GL_INVALID_OPERATION);
                return;
            }
            gl_set_pending_error(GL_INVALID_ENUM);
            return;
        }
        if (front_cnt > 1) { gl_set_pending_error(GL_INVALID_OPERATION); return; }
        gl_sb_set_draw(snap[0] == GL_FRONT_LEFT ? GL_FRONT_LEFT : GL_NONE);
        for (GLsizei i = 0; i < n; i++) mapped[i] = (snap[i] == GL_FRONT_LEFT) ? GL_BACK_LEFT : snap[i];
        fn(n, mapped);
        return;
    }
    if (n > 0 && bufs) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(GLenum), &bytes) || !tt_mem_readable(bufs, bytes)) {
            gl_set_pending_error(GL_INVALID_VALUE);
            return;
        }
        if (cur_ctx) {
            for (GLsizei i = 0; i < n; i++) {
                uint32_t b = 0;
                if (tt_peek_u32(bufs + i, &b) && gl_mode_uses_front((GLenum)b)) { gl_mark_front_exch(false); break; }
            }
        }
    }
    fn(n, bufs);
}
static void wrap_glDrawBuffers(GLsizei n, const GLenum *bufs)
{
    gl_draw_buffers_common(n, bufs, __atomic_load_n(&real_glDrawBuffers, __ATOMIC_ACQUIRE));
}
static void wrap_glDrawBuffersARB(GLsizei n, const GLenum *bufs)
{
    gl_draw_buffers_common(n, bufs, __atomic_load_n(&real_glDrawBuffersARB, __ATOMIC_ACQUIRE));
}
static void wrap_glCreateMemoryObjectsEXT(GLsizei n, GLuint *ids)
{
    __atomic_load_n(&real_glCreateMemoryObjectsEXT, __ATOMIC_ACQUIRE)(n, ids);
    if (n > 0) gl_mark_shared_obj();
}
static bool gl_check_gen_ids(GLsizei n, GLuint *ids)
{
    if (n <= 0 || !ids) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes)) { gl_set_pending_error(GL_OUT_OF_MEMORY); return false; }
    if (!tt_mem_writable(ids, bytes)) { gl_set_pending_error(GL_INVALID_VALUE); return false; }
    return true;
}
static void wrap_glGenFramebuffers(GLsizei n, GLuint *ids) { if (!gl_check_gen_ids(n, ids)) return; __atomic_load_n(&real_glGenFramebuffers, __ATOMIC_ACQUIRE)(n, ids); gl_record_fbos(n, ids); }
static void wrap_glGenFramebuffersEXT(GLsizei n, GLuint *ids) { if (!gl_check_gen_ids(n, ids)) return; __atomic_load_n(&real_glGenFramebuffersEXT, __ATOMIC_ACQUIRE)(n, ids); gl_record_fbos(n, ids); }
static void wrap_glCreateFramebuffers(GLsizei n, GLuint *ids) { if (!gl_check_gen_ids(n, ids)) return; __atomic_load_n(&real_glCreateFramebuffers, __ATOMIC_ACQUIRE)(n, ids); gl_record_fbos(n, ids); }
static bool gl_ext_fbo_translate_delete(GLsizei n, const GLuint *ids, void (*fn)(GLsizei, const GLuint *));
static bool gl_ext_rbo_translate_delete(GLsizei n, const GLuint *ids, void (*fn)(GLsizei, const GLuint *));
static void wrap_glDeleteFramebuffers(GLsizei n, const GLuint *ids)
{
    auto fn = __atomic_load_n(&real_glDeleteFramebuffers, __ATOMIC_ACQUIRE);
    if (gl_ext_fbo_translate_delete(n, ids, fn)) return;
    if (!gl_erase_fbos(n, ids)) return;
    fn(n, ids);
}
static void wrap_glDeleteFramebuffersEXT(GLsizei n, const GLuint *ids)
{
    auto fn = __atomic_load_n(&real_glDeleteFramebuffersEXT, __ATOMIC_ACQUIRE);
    if (gl_ext_fbo_translate_delete(n, ids, fn)) return;
    if (!gl_erase_fbos(n, ids)) return;
    fn(n, ids);
}
static void wrap_glBindFramebuffer(GLenum target, GLuint fb)
{
    if (fb && cur_ctx && !gl_has_fbo(fb)) { gl_set_pending_error(GL_INVALID_OPERATION); return; }
    if (fb && !gl_ctx_is_core()) gl_mark_shared_obj();
    __atomic_load_n(&real_glBindFramebuffer, __ATOMIC_ACQUIRE)(target, gl_ext_fbo_real(fb, false));
}
static void wrap_glBindFramebufferEXT(GLenum target, GLuint fb)
{
    GLuint real_fb = (fb && cur_ctx) ? gl_bind_fbo_ext(fb) : fb;
    __atomic_load_n(&real_glBindFramebufferEXT, __ATOMIC_ACQUIRE)(target, real_fb);
}
static void wrap_glGenRenderbuffers(GLsizei n, GLuint *ids) { if (!gl_check_gen_ids(n, ids)) return; __atomic_load_n(&real_glGenRenderbuffers, __ATOMIC_ACQUIRE)(n, ids); gl_record_rbos(n, ids); }
static void wrap_glGenRenderbuffersEXT(GLsizei n, GLuint *ids) { if (!gl_check_gen_ids(n, ids)) return; __atomic_load_n(&real_glGenRenderbuffersEXT, __ATOMIC_ACQUIRE)(n, ids); gl_record_rbos(n, ids); }
static void wrap_glCreateRenderbuffers(GLsizei n, GLuint *ids) { if (!gl_check_gen_ids(n, ids)) return; __atomic_load_n(&real_glCreateRenderbuffers, __ATOMIC_ACQUIRE)(n, ids); gl_record_rbos(n, ids); }
static void wrap_glDeleteRenderbuffers(GLsizei n, const GLuint *ids)
{
    auto fn = __atomic_load_n(&real_glDeleteRenderbuffers, __ATOMIC_ACQUIRE);
    if (gl_ext_rbo_translate_delete(n, ids, fn)) return;
    if (!gl_erase_rbos(n, ids)) return;
    fn(n, ids);
}
static void wrap_glDeleteRenderbuffersEXT(GLsizei n, const GLuint *ids)
{
    auto fn = __atomic_load_n(&real_glDeleteRenderbuffersEXT, __ATOMIC_ACQUIRE);
    if (gl_ext_rbo_translate_delete(n, ids, fn)) return;
    if (!gl_erase_rbos(n, ids)) return;
    fn(n, ids);
}
static void wrap_glBindRenderbuffer(GLenum target, GLuint rb)
{
    GLuint real_rb = rb;
    if (rb && cur_ctx) {
        if (!gl_bind_rbo(rb, &real_rb)) { gl_set_pending_error(GL_INVALID_OPERATION); return; }
        gl_mark_shared_obj();
    }
    __atomic_load_n(&real_glBindRenderbuffer, __ATOMIC_ACQUIRE)(target, real_rb);
}
static void wrap_glBindRenderbufferEXT(GLenum target, GLuint rb)
{
    GLuint real_rb = (rb && cur_ctx) ? gl_bind_rbo_ext(rb) : rb;
    __atomic_load_n(&real_glBindRenderbufferEXT, __ATOMIC_ACQUIRE)(target, real_rb);
}
static void wrap_glGenBuffers(GLsizei n, GLuint *ids) { __atomic_load_n(&real_glGenBuffers, __ATOMIC_ACQUIRE)(n, ids); if (n > 0) gl_mark_shared_obj(); }
static void wrap_glGenBuffersARB(GLsizei n, GLuint *ids) { __atomic_load_n(&real_glGenBuffersARB, __ATOMIC_ACQUIRE)(n, ids); if (n > 0) gl_mark_shared_obj(); }
static void wrap_glCreateBuffers(GLsizei n, GLuint *ids) { __atomic_load_n(&real_glCreateBuffers, __ATOMIC_ACQUIRE)(n, ids); if (n > 0) gl_mark_shared_obj(); }
static void wrap_glBindBuffer(GLenum t, GLuint id) { if (id) gl_mark_shared_obj(); __atomic_load_n(&real_glBindBuffer, __ATOMIC_ACQUIRE)(t, id); }
static void wrap_glBindBufferARB(GLenum t, GLuint id) { if (id) gl_mark_shared_obj(); __atomic_load_n(&real_glBindBufferARB, __ATOMIC_ACQUIRE)(t, id); }
static void wrap_glGenTextures(GLsizei n, GLuint *ids) { __atomic_load_n(&real_glGenTextures, __ATOMIC_ACQUIRE)(n, ids); if (n > 0) gl_mark_shared_obj(); }
static void wrap_glGenTexturesEXT(GLsizei n, GLuint *ids) { __atomic_load_n(&real_glGenTexturesEXT, __ATOMIC_ACQUIRE)(n, ids); if (n > 0) gl_mark_shared_obj(); }
static void wrap_glCreateTextures(GLenum t, GLsizei n, GLuint *ids) { __atomic_load_n(&real_glCreateTextures, __ATOMIC_ACQUIRE)(t, n, ids); if (n > 0) gl_mark_shared_obj(); }
static void wrap_glBindTexture(GLenum t, GLuint id) { if (id) gl_mark_shared_obj(); __atomic_load_n(&real_glBindTexture, __ATOMIC_ACQUIRE)(t, id); }
static void wrap_glBindTextureEXT(GLenum t, GLuint id) { if (id) gl_mark_shared_obj(); __atomic_load_n(&real_glBindTextureEXT, __ATOMIC_ACQUIRE)(t, id); }
static void wrap_glGenSamplers(GLsizei n, GLuint *ids) { __atomic_load_n(&real_glGenSamplers, __ATOMIC_ACQUIRE)(n, ids); if (n > 0) gl_mark_shared_obj(); }
static void wrap_glCreateSamplers(GLsizei n, GLuint *ids) { __atomic_load_n(&real_glCreateSamplers, __ATOMIC_ACQUIRE)(n, ids); if (n > 0) gl_mark_shared_obj(); }
static void wrap_glBindSampler(GLuint unit, GLuint id) { if (id) gl_mark_shared_obj(); __atomic_load_n(&real_glBindSampler, __ATOMIC_ACQUIRE)(unit, id); }
static GLuint wrap_glGenLists(GLsizei r) { GLuint res = __atomic_load_n(&real_glGenLists, __ATOMIC_ACQUIRE)(r); if (res) gl_mark_shared_obj(); return res; }
static void wrap_glNewList(GLuint list, GLenum mode) { if (list) gl_mark_shared_obj(); __atomic_load_n(&real_glNewList, __ATOMIC_ACQUIRE)(list, mode); }
static void wrap_glGenProgramsARB(GLsizei n, GLuint *ids)
{
    if (gl_ctx_is_core()) {
        if (n < 0) { gl_set_pending_error(GL_INVALID_VALUE); return; }
        if (n > 0 && ids) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes)) {
                gl_set_pending_error(GL_OUT_OF_MEMORY); return;
            }
            if (!tt_mem_writable(ids, bytes)) {
                gl_set_pending_error(GL_INVALID_VALUE); return;
            }
            GLuint base = gl_alloc_core_legacy_id((GLuint)n);
            for (GLsizei i = 0; i < n; i++) ids[i] = base + (GLuint)i;
            gl_mark_shared_obj();
        }
        return;
    }
    __atomic_load_n(&real_glGenProgramsARB, __ATOMIC_ACQUIRE)(n, ids);
    if (n > 0) gl_mark_shared_obj();
}
static void wrap_glBindProgramARB(GLenum t, GLuint id)
{
    if (id) gl_mark_shared_obj();
    if (gl_ctx_is_core()) return;
    __atomic_load_n(&real_glBindProgramARB, __ATOMIC_ACQUIRE)(t, id);
}
static void wrap_glProgramStringARB(GLenum t, GLenum fmt, GLsizei len, const void *str)
{
    if (gl_ctx_is_core()) return;
    __atomic_load_n(&real_glProgramStringARB, __ATOMIC_ACQUIRE)(t, fmt, len, str);
}
static void wrap_glDeleteProgramsARB(GLsizei n, const GLuint *ids)
{
    if (gl_ctx_is_core()) return;
    __atomic_load_n(&real_glDeleteProgramsARB, __ATOMIC_ACQUIRE)(n, ids);
}
static GLuint wrap_glGenFragmentShadersATI(GLuint range)
{
    if (gl_ctx_is_core()) {
        if (!range) return 0;
        gl_mark_shared_obj();
        return gl_alloc_core_legacy_id(range);
    }
    GLuint r = __atomic_load_n(&real_glGenFragmentShadersATI, __ATOMIC_ACQUIRE)(range);
    if (r) gl_mark_shared_obj();
    return r;
}
static void wrap_glBindFragmentShaderATI(GLuint id)
{
    if (id) gl_mark_shared_obj();
    if (gl_ctx_is_core()) return;
    __atomic_load_n(&real_glBindFragmentShaderATI, __ATOMIC_ACQUIRE)(id);
}
static void wrap_glDeleteFragmentShaderATI(GLuint id)
{
    if (gl_ctx_is_core()) return;
    __atomic_load_n(&real_glDeleteFragmentShaderATI, __ATOMIC_ACQUIRE)(id);
}
static GLuint wrap_glCreateProgram(void) { GLuint r = __atomic_load_n(&real_glCreateProgram, __ATOMIC_ACQUIRE)(); if (r) gl_mark_shared_obj(); return r; }
static GLhandleARB wrap_glCreateProgramObjectARB(void) { GLhandleARB r = __atomic_load_n(&real_glCreateProgramObjectARB, __ATOMIC_ACQUIRE)(); if (r) gl_mark_shared_obj(); return r; }
static GLuint wrap_glCreateShader(GLenum t) { GLuint r = __atomic_load_n(&real_glCreateShader, __ATOMIC_ACQUIRE)(t); if (r) gl_mark_shared_obj(); return r; }
static GLhandleARB wrap_glCreateShaderObjectARB(GLenum t) { GLhandleARB r = __atomic_load_n(&real_glCreateShaderObjectARB, __ATOMIC_ACQUIRE)(t); if (r) gl_mark_shared_obj(); return r; }
static GLuint wrap_glCreateShaderProgramv(GLenum t, GLsizei n, const GLchar *const *s) { GLuint r = __atomic_load_n(&real_glCreateShaderProgramv, __ATOMIC_ACQUIRE)(t, n, s); if (r) gl_mark_shared_obj(); return r; }
static void wrap_glGenSemaphoresEXT(GLsizei n, GLuint *ids)
{
    if (gl_ctx_sw_sem()) { gl_sw_sem_gen(n, ids); return; }
    __atomic_load_n(&real_glGenSemaphoresEXT, __ATOMIC_ACQUIRE)(n, ids);
    if (n > 0) gl_mark_shared_obj();
}
static void wrap_glDeleteSemaphoresEXT(GLsizei n, const GLuint *ids)
{
    if (gl_ctx_sw_sem()) { gl_sw_sem_del(n, ids); return; }
    if (n > 0 && ids && cur_ctx && !gl_sw_sem_del(n, ids)) return;
    __atomic_load_n(&real_glDeleteSemaphoresEXT, __ATOMIC_ACQUIRE)(n, ids);
}
static GLboolean wrap_glIsSemaphoreEXT(GLuint id)
{
    if (gl_ctx_sw_sem()) return gl_sw_sem_is(id);
    if (gl_sw_sem_is(id)) return GL_TRUE;
    return __atomic_load_n(&real_glIsSemaphoreEXT, __ATOMIC_ACQUIRE)(id);
}
static void wrap_glWaitSemaphoreEXT(GLuint sem, GLuint nb, const GLuint *bufs, GLuint nt, const GLuint *texs, const GLenum *layouts)
{
    if (gl_ctx_sw_sem()) {
        if (!gl_sw_sem_is(sem)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
        if (auto sync = gl_sw_sem_sync(sem)) {
            uint64_t v = 1;
            tt_kmt_sync_wait(&sync, &v, 1, false, UINT64_MAX, true);
        }
        wrap_glFlush();
        return;
    }
    if (gl_sw_sem_is(sem)) {
        if (auto sync = gl_sw_sem_sync(sem)) {
            uint64_t v = 1;
            tt_kmt_sync_wait(&sync, &v, 1, false, UINT64_MAX, true);
        }
        wrap_glFlush();
        return;
    }
    tt::NoSuspend ns;
    __atomic_load_n(&real_glWaitSemaphoreEXT, __ATOMIC_ACQUIRE)(sem, nb, bufs, nt, texs, layouts);
}
static void wrap_glSignalSemaphoreEXT(GLuint sem, GLuint nb, const GLuint *bufs, GLuint nt, const GLuint *texs, const GLenum *layouts)
{
    if (gl_ctx_sw_sem()) {
        if (!gl_sw_sem_is(sem)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
        if (auto sync = gl_sw_sem_sync(sem)) {
            wrap_glFinish();
            tt_kmt_sync_signal(sync, 1);
        } else {
            wrap_glFlush();
        }
        return;
    }
    if (gl_sw_sem_is(sem)) {
        if (auto sync = gl_sw_sem_sync(sem)) {
            wrap_glFinish();
            tt_kmt_sync_signal(sync, 1);
        } else {
            wrap_glFlush();
        }
        return;
    }
    tt::NoSuspend ns;
    __atomic_load_n(&real_glSignalSemaphoreEXT, __ATOMIC_ACQUIRE)(sem, nb, bufs, nt, texs, layouts);
}
static GLsync wrap_glFenceSync(GLenum cond, GLbitfield flags)
{
    GLsync rs = __atomic_load_n(&real_glFenceSync, __ATOMIC_ACQUIRE)(cond, flags);
    return rs ? gl_sync_add(rs) : nullptr;
}
static GLboolean wrap_glIsSync(GLsync s)
{
    if (!cur_ctx || !s) return GL_FALSE;
    GLsync rs = gl_sync_lookup(s, false);
    return rs ? __atomic_load_n(&real_glIsSync, __ATOMIC_ACQUIRE)(rs) : GL_FALSE;
}
static inline void gl_set_driver_invalid_value()
{
    /* Trigger GL_INVALID_VALUE in the host GL context's real error queue without modifying state. */
    if (p_glViewport && (void *)p_glViewport != (void *)gl_noop) { tt::NoSuspend ns; p_glViewport(0, 0, -1, 0); }
    else gl_set_pending_error(GL_INVALID_VALUE);
}
static void wrap_glDeleteSync(GLsync s)
{
    if (!cur_ctx || !s) return;
    GLsync rs = gl_sync_lookup(s, true);
    if (rs) __atomic_load_n(&real_glDeleteSync, __ATOMIC_ACQUIRE)(rs);
    else gl_set_driver_invalid_value();
}
static GLenum wrap_glClientWaitSync(GLsync s, GLbitfield flags, GLuint64 timeout)
{
    if (!cur_ctx || !s) { gl_set_driver_invalid_value(); return 0x911D /* GL_WAIT_FAILED */; }
    GLsync rs = gl_sync_lookup(s, false);
    if (!rs) { gl_set_driver_invalid_value(); return 0x911D; }
    return __atomic_load_n(&real_glClientWaitSync, __ATOMIC_ACQUIRE)(rs, flags, timeout);
}
static void wrap_glWaitSync(GLsync s, GLbitfield flags, GLuint64 timeout)
{
    if (!cur_ctx || !s) { gl_set_driver_invalid_value(); return; }
    GLsync rs = gl_sync_lookup(s, false);
    if (!rs) { gl_set_driver_invalid_value(); return; }
    __atomic_load_n(&real_glWaitSync, __ATOMIC_ACQUIRE)(rs, flags, timeout);
}
static void wrap_glGetSynciv(GLsync s, GLenum pname, GLsizei count, GLsizei *len, GLint *vals)
{
    if (!cur_ctx || !s) { gl_set_driver_invalid_value(); return; }
    GLsync rs = gl_sync_lookup(s, false);
    if (!rs) { gl_set_driver_invalid_value(); return; }
    __atomic_load_n(&real_glGetSynciv, __ATOMIC_ACQUIRE)(rs, pname, count, len, vals);
}

#define WRAP_GL(fn) if (!strcmp(name, #fn)) { __atomic_store_n(&real_##fn, (decltype(real_##fn))p, __ATOMIC_RELEASE); return (void *)wrap_##fn; }
static void *wrap_gl_win32_get(const char *name, void *p)
{
    if (!strcmp(name, "glImportMemoryWin32HandleEXT")) return (void *)wrap_glImportMemoryWin32HandleEXT;
    if (!strcmp(name, "glImportMemoryWin32NameEXT")) return (void *)wrap_glImportMemoryWin32NameEXT;
    if (!strcmp(name, "glImportSemaphoreWin32HandleEXT")) return (void *)wrap_glImportSemaphoreWin32HandleEXT;
    if (!strcmp(name, "glImportSemaphoreWin32NameEXT")) return (void *)wrap_glImportSemaphoreWin32NameEXT;
    if (!p) return nullptr;
    WRAP_GL(glGetError)
    WRAP_GL(glGetString) WRAP_GL(glGetStringi)
    /* Guard GL_DEVICE_NODE_MASK_EXT / GL_DEVICE_LUID_EXT: Mesa's st_Get*v dereferences a NULL
     * pipe_screen->get_device_node_mask pointer on drivers without GL_EXT_memory_object_win32. */
    WRAP_GL(glGetIntegerv) WRAP_GL(glGetInteger64v) WRAP_GL(glGetBooleanv) WRAP_GL(glGetFloatv)
    WRAP_GL(glGetDoublev) WRAP_GL(glGetUnsignedBytevEXT) WRAP_GL(glGetIntegeri_v) WRAP_GL(glGetInteger64i_v)
    WRAP_GL(glGetBooleani_v) WRAP_GL(glGetFloati_v) WRAP_GL(glGetDoublei_v) WRAP_GL(glGetUnsignedBytei_vEXT)
    WRAP_GL(glClear) WRAP_GL(glFinish) WRAP_GL(glFlush) WRAP_GL(glReadPixels) WRAP_GL(glCopyPixels) WRAP_GL(glReadBuffer) WRAP_GL(glDrawBuffer) WRAP_GL(glDrawBuffers) WRAP_GL(glDrawBuffersARB)
    WRAP_GL(glBlitFramebuffer) WRAP_GL(glBlitFramebufferEXT)
    WRAP_GL(glCopyTexImage1D) WRAP_GL(glCopyTexImage2D) WRAP_GL(glCopyTexSubImage1D) WRAP_GL(glCopyTexSubImage2D) WRAP_GL(glCopyTexSubImage3D)
    WRAP_GL(glNamedFramebufferReadBuffer) WRAP_GL(glNamedFramebufferDrawBuffer) WRAP_GL(glNamedFramebufferDrawBuffers)
    WRAP_GL(glGetFramebufferParameteriv) WRAP_GL(glGetNamedFramebufferParameteriv)
    WRAP_GL(glGenFramebuffers) WRAP_GL(glGenFramebuffersEXT) WRAP_GL(glCreateFramebuffers)
    WRAP_GL(glDeleteFramebuffers) WRAP_GL(glDeleteFramebuffersEXT) WRAP_GL(glBindFramebuffer) WRAP_GL(glBindFramebufferEXT)
    WRAP_GL(glGenRenderbuffers) WRAP_GL(glGenRenderbuffersEXT) WRAP_GL(glCreateRenderbuffers)
    WRAP_GL(glDeleteRenderbuffers) WRAP_GL(glDeleteRenderbuffersEXT) WRAP_GL(glBindRenderbuffer) WRAP_GL(glBindRenderbufferEXT)
    WRAP_GL(glGenBuffers) WRAP_GL(glGenBuffersARB) WRAP_GL(glCreateBuffers) WRAP_GL(glBindBuffer) WRAP_GL(glBindBufferARB)
    WRAP_GL(glGenTextures) WRAP_GL(glGenTexturesEXT) WRAP_GL(glCreateTextures) WRAP_GL(glBindTexture) WRAP_GL(glBindTextureEXT)
    WRAP_GL(glGenSamplers) WRAP_GL(glCreateSamplers) WRAP_GL(glBindSampler)
    WRAP_GL(glGenLists) WRAP_GL(glNewList) WRAP_GL(glGenProgramsARB) WRAP_GL(glBindProgramARB)
    WRAP_GL(glProgramStringARB) WRAP_GL(glDeleteProgramsARB)
    WRAP_GL(glGenFragmentShadersATI) WRAP_GL(glBindFragmentShaderATI) WRAP_GL(glDeleteFragmentShaderATI)
    WRAP_GL(glCreateProgram) WRAP_GL(glCreateProgramObjectARB) WRAP_GL(glCreateShader) WRAP_GL(glCreateShaderObjectARB)
    WRAP_GL(glCreateShaderProgramv) WRAP_GL(glCreateMemoryObjectsEXT)
    WRAP_GL(glGenSemaphoresEXT) WRAP_GL(glDeleteSemaphoresEXT) WRAP_GL(glIsSemaphoreEXT)
    WRAP_GL(glWaitSemaphoreEXT) WRAP_GL(glSignalSemaphoreEXT)
    WRAP_GL(glFenceSync) WRAP_GL(glIsSync) WRAP_GL(glDeleteSync) WRAP_GL(glClientWaitSync) WRAP_GL(glWaitSync) WRAP_GL(glGetSynciv)
    return p;
}
#undef WRAP_GL

extern "C" void tt_nostop_refresh(void);
static void gl_init()
{
    name_for_drivers();
    /* Allow "#extension" after code in GLSL shaders (matching Windows drivers, Unigine Heaven/Valley,
     * tests/opengl.c:304). Set lazily via tt_unix_env_set_default() on OpenGL init rather than main()
     * so startup/Vulkan probes never emit Mesa's ATTENTION stderr line and post-start environ stays MT-safe. */
    { extern bool tt_unix_env_set_default(const char *name, const char *val, const char *marker, const char *marker_val);
      tt_unix_env_set_default("allow_glsl_extension_directive_midshader", "true", "TITANIA_AUTO_GLSL_MIDSHADER", "1"); }
    void *egl = dlopen("libEGL.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!egl) { TT_FIXME("OpenGL: libEGL.so.1 not found (%s)\n", dlerror()); return; }
#define X(n) h_##n = (decltype(&::n))dlsym(egl, #n);
    EGL_FUNCS(X)
#undef X
    h_eglSwapBuffers = (decltype(&::eglSwapBuffers))dlsym(egl, "eglSwapBuffers");
    if (!h_eglGetPlatformDisplay || !h_eglInitialize || !h_eglSwapBuffers) { TT_FIXME("OpenGL: libEGL lacks EGL 1.5\n"); return; }
    if (tt_frame_trace) h_eglSwapBuffers = (decltype(&::eglSwapBuffers))tt_frame_gl("eglSwapBuffers", (void *)h_eglSwapBuffers);
    void *wl = tt_wl_available() ? tt_wl_display() : NULL;
    if (wl) {
        void *we = dlopen("libwayland-egl.so.1", RTLD_NOW | RTLD_LOCAL);
        if (we) {
            h_wl_egl_window_create = (decltype(h_wl_egl_window_create.fn))dlsym(we, "wl_egl_window_create");
            h_wl_egl_window_destroy = (decltype(h_wl_egl_window_destroy.fn))dlsym(we, "wl_egl_window_destroy");
            h_wl_egl_window_resize = (decltype(h_wl_egl_window_resize.fn))dlsym(we, "wl_egl_window_resize");
        }
        if (h_wl_egl_window_create) dpy = h_eglGetPlatformDisplay(EGL_PLATFORM_WAYLAND_KHR, wl, NULL);
        gl_wayland = dpy != EGL_NO_DISPLAY;
    }
    if (dpy == EGL_NO_DISPLAY) dpy = h_eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
    EGLint maj, min;
    if (dpy == EGL_NO_DISPLAY || !h_eglInitialize(dpy, &maj, &min)) { TT_FIXME("OpenGL: no EGL display (error %#x)\n", h_eglGetError()); return; }
    const char *ext = h_eglQueryString(dpy, EGL_EXTENSIONS);
    has_no_config = ext && strstr(ext, "EGL_KHR_no_config_context");
    has_colorspace = ext && strstr(ext, "EGL_KHR_gl_colorspace");
    has_present_opaque = ext && strstr(ext, "EGL_EXT_present_opaque");
    has_no_error = ext && strstr(ext, "EGL_KHR_create_context_no_error");
    if (gl_wayland) {
        EGLDisplay sld = h_eglGetPlatformDisplay(EGL_PLATFORM_SURFACELESS_MESA, EGL_DEFAULT_DISPLAY, NULL);
        EGLint smaj = 0, smin = 0;
        if (sld != EGL_NO_DISPLAY && h_eglInitialize(sld, &smaj, &smin)) {
            pbuf_dpy = sld;
            const char *sext = h_eglQueryString(pbuf_dpy, EGL_EXTENSIONS);
            pbuf_has_no_config = sext && strstr(sext, "EGL_KHR_no_config_context");
        } else {
            pbuf_dpy = dpy;
            pbuf_has_no_config = has_no_config;
        }
    } else {
        pbuf_dpy = dpy;
        pbuf_has_no_config = has_no_config;
    }
    h_eglBindAPI(EGL_OPENGL_API);
    build_formats();
    if (fmts.empty()) { TT_FIXME("OpenGL: no usable EGL configs\n"); return; }
    void *libgl = dlopen("libOpenGL.so.0", RTLD_NOW | RTLD_LOCAL);
    tt_nostop_refresh();
    for (const gl_func &f : gl_funcs) {
        void *p = libgl ? dlsym(libgl, f.name) : NULL;
        if (!p) p = (void *)h_eglGetProcAddress(f.name);
        void *w = wrap_gl_win32_get(f.name, p);
        if (w) *f.host = tt_frame_gl(f.name, w);
    }
    p_glBlendBarrier = (void (*)(void))h_eglGetProcAddress("glBlendBarrier");
    TT_TRACE("OpenGL: EGL %d.%d on %s, %zu pixel formats, vendor %s\n", maj, min, gl_wayland ? "Wayland" : "surfaceless",
             fmts.size(), h_eglQueryString(dpy, EGL_VENDOR));
    pthread_condattr_t ca; pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&gl_cond, &ca);
    pthread_condattr_destroy(&ca);
    gl_ok = true;
}
static int gl_inited;
[[gnu::noinline, gnu::cold]] static WINAPI bool gl_init_cold()
{
    pthread_once(&gl_once, gl_init);
    __atomic_store_n(&gl_inited, 1, __ATOMIC_RELEASE);
    return gl_ok;
}
static inline bool gl_ready()
{
    if (__builtin_expect(__atomic_load_n(&gl_inited, __ATOMIC_ACQUIRE), 1)) return gl_ok;
    return gl_init_cold();
}

/* ------------------------------------------------------------------ contexts and surfaces */

/* the app's debug callbacks: ms_abi, unlike the host's GLDEBUGPROC */
typedef void (WINAPI *app_debugproc)(GLenum, GLenum, GLuint, GLenum, GLsizei, const GLchar *, const void *);
typedef void (WINAPI *app_debugproc_amd)(GLuint, GLenum, GLenum, GLsizei, const GLchar *, void *);
struct gl_dbg_slot {
    app_debugproc dbg = nullptr;
    const void *dbg_user = nullptr;
    app_debugproc_amd dbg_amd = nullptr;
    void *dbg_amd_user = nullptr;
    bool core_set = false, arb_set = false, amd_set = false;
};
/* Lock order: gl_lock -> dbg_lock (never acquire gl_lock under dbg_lock; never hold dbg_lock across guest callbacks). */
static pthread_mutex_t dbg_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<uintptr_t, gl_dbg_slot> dbg_slots;
static uintptr_t dbg_next_id = 1;
static uintptr_t alloc_dbg_id()
{
    pthread_mutex_lock(&dbg_lock);
    uintptr_t id;
    do { id = dbg_next_id++; } while (!id || dbg_slots.count(id));
    pthread_mutex_unlock(&dbg_lock);
    return id;
}
struct egl_attrs {
    EGLint v[32] = { EGL_NONE };
    size_t n = 1;
    const EGLint *data() const { return v; }
    size_t size() const { return n; }
    EGLint operator[](size_t i) const { return v[i]; }
};
struct glctx {
    uint32_t magic;
    EGLDisplay edpy;
    EGLContext ctx;
    egl_attrs attrs;
    EGLenum api;
    int fmt;
    bool is_shared = false;
    std::shared_ptr<gl_share_group> group;
    bool used;
    bool is_core = false;
    int report_major = 0, report_minor = 0;
    bool is_bitmap = false;
    int bmp_w = 0, bmp_h = 0, bmp_bpp = 32;
    EGLSurface bmp_surf = EGL_NO_SURFACE;
    HGDIOBJ synced_bmp = nullptr;
    bool bmp_dirty = false;
    bool is_peer = false;
    EGLSurface peer_surf = EGL_NO_SURFACE;
    int peer_w = 0, peer_h = 0;
    uint64_t seen_peer_gen = 0;
    uint32_t peer_mark = 0;   /* the colour of what this peer has not drawn (it came when the picture was not saved), 0: none */
    bool has_pending_state = false;
    gl_state_snap pending_state = {};
    pid_t owner;   /* thread it is current on, 0: none */
    int8_t win32_mem_ext = -1;   /* cached host GL_EXT_memory_object_win32 check (-1 unchecked, 0 absent, 1 present) */
    int8_t extra_exts_ready = 0;
    int8_t sw_gl_sem = 0;
    const char *extra_exts[4] = {};
    uint8_t extra_exts_n = 0;
    char *ext_str_cache = nullptr;
    uintptr_t dbg_id = 0;
    GLenum pending_gl_error = GL_NO_ERROR;
    GLenum sb_draw_buf = GL_FRONT;
    GLenum sb_read_buf = GL_FRONT;
    std::unordered_set<GLuint> gen_fbos;   /* Core Profile FBOs are per-context container objects (not shared across wglShareLists) */
    std::unordered_map<GLuint, GLuint> ext_fbo_map;   /* implicit Core Profile glBindFramebufferEXT guest ID -> host FBO */
#ifndef __x86_64__
    std::unordered_map<const GLubyte *, char *> guest_str_map;
    std::vector<char *> guest_str_owned;
#endif
    ~glctx()
    {
        if (ext_str_cache) tt_heap_free(ext_str_cache);
#ifndef __x86_64__
        for (char *s : guest_str_owned) tt_heap_free(s);
#endif
    }
};
static const uint32_t CTX_MAGIC = 0x4c474c57;
static std::unordered_map<void *, glctx *> contexts;   /* live HGLRCs (a stale handle never touches freed memory) */
static uint32_t peer_ctx_count = 0;                    /* live contexts converted to is_peer (protected by gl_lock, atomic load on fast path) */
struct gl_gamma;
void tt_gl_gamma_draw(gl_gamma **gp, void *(*get_proc)(const char *), int w, int h);
void tt_gl_gamma_free(gl_gamma *g);
struct glsurf {   /* never freed: a pending frame callback may still increment frame_seq */
    HWND hwnd = nullptr; int fmt = 0;
    EGLDisplay edpy = EGL_NO_DISPLAY;
    EGLSurface surf = EGL_NO_SURFACE;
    EGLContext swap_ctx = EGL_NO_CONTEXT;   /* lazily created for unbound / cross-surface SwapBuffers */
    gl_gamma *gamma = nullptr;              /* private GL state owned by swap_ctx (gl_gamma.cpp) */
    tt::CallMutex swap_bind_lock;           /* non-nosuspend lock across slow-path helper-ctx bind + eglSwapBuffers */
    struct wl_egl_window *ew = nullptr;
    struct tt_wl_window *ww = nullptr;
    struct tt_wl_child *wl_child = nullptr;
    struct tt_wl_detached_role *detached_role = nullptr;
    void *wls = nullptr;
    void *detached_wls = nullptr;
    bool wayland = false;
    bool swap_preserved = false;
    bool dead = false;
    uint32_t refs = 1;
    uint32_t in_swap = 0;
    uint32_t destroy_waiters = 0;
    int w = 0, h = 0;
    uint32_t frame_seq = 0;
    uint32_t frame_wait_seq = 0;
    bool frame_pending = false;
    bool no_frames = false;        /* the callback after frame_wait_seq did not come: vblanks are the clock until it does */
    int swap_mon = -1;             /* swap interval 2 and more, no_frames: the monitor and its vblank count at the last swap */
    uint64_t swap_count = 0;
    bool preconfig_swapped = false;
    int interval = 1;
    int egl_interval = -1;         /* last eglSwapInterval sent for this surface (-1: unset) */
    int8_t tearing_applied = -1;   /* last wp_tearing_control_v1 hint sent (-1: unset, 0: vsync, 1: async) */
    bool presented = false;        /* true once at least one swap succeeded on s->wls */
    uint8_t *front_px = nullptr;   /* offscreen/unmapped double-buffer PFD_SWAP_EXCHANGE front buffer */
    size_t front_bytes = 0;
    int front_w = 0, front_h = 0;
    bool front_exch_needed = false; /* set once GL_FRONT or pixel read/copy touches this surface */
    uint8_t *peer_px = nullptr;    /* cross-thread same-window writeback buffer */
    size_t peer_bytes = 0;
    int peer_w = 0, peer_h = 0;
    uint64_t peer_gen = 0;
    uint32_t peer_mark = 0;        /* pixels of this colour in peer_px were not drawn by the peer (glctx::peer_mark) */
    bool peer_skipped = false;     /* the picture was not saved, peer_px is older: there was no second context */
    bool peer_waited = false;
    int64_t peer_ns = 0;           /* the last wglMakeCurrent of the context that was current on it already (tt_vblank_now) */
    uint32_t cross_swap_pending = 0;   /* cross-thread SwapBuffers queued while another thread owns surf */
    pid_t bound_tid = 0;               /* thread that currently has surf bound in EGL (0: none) */
    glsurf *next_retired = nullptr;    /* intrusive list of surfaces deferred from tt_unwind_ending (gl_lock) */
    bool retired_queued = false;
};
static std::unordered_map<HWND, glsurf *> surfaces;

static __attribute__((noinline)) void gl_log_capped(unsigned *cnt, const char *fmt, ...)
{
    extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
    if (!tt_trace_budget_of(cnt, "OpenGL failures", 16)) return;
    char buf[256];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    tt_log("OpenGL: %s\n", buf);
}

static pthread_cond_t gl_create_cv = PTHREAD_COND_INITIALIZER;
/* gl_lock not held; e belongs to no glctx any more */
static void destroy_ectx(gl_share_group *g, EGLDisplay d, EGLContext e)
{
    pthread_mutex_lock(&gl_lock);
    bool later = false;
    while (g->creating && !tt_process_only_exiter()) {
        if (tt::try_vec_grow(g->late, g->late.size() + 1u)) {
            g->late.push_back({ d, e });
            later = true;
            break;
        }
        tt_cond_wait_look(&gl_create_cv, &gl_lock);
    }
    pthread_mutex_unlock(&gl_lock);
    if (!later) h_eglDestroyContext(d, e);
}
static void undo_creating(void *p)
{
    auto *g = static_cast<gl_share_group *>(p);
    if (!g) return;
    tt::PlainLock l(gl_lock);
    if (!--g->creating) pthread_cond_broadcast(&gl_create_cv);
}
/* gl_lock not held: the eglCreateContext that raised g->creating is over */
static void creation_done(gl_share_group *g, tt::UnwindUndo *undo = nullptr)
{
    std::vector<std::pair<EGLDisplay, EGLContext>> late;
    pthread_mutex_lock(&gl_lock);
    if (!--g->creating) {
        late.swap(g->late);
        pthread_cond_broadcast(&gl_create_cv);
    }
    if (undo) undo->end();
    pthread_mutex_unlock(&gl_lock);
    if (undo) tt_nosuspend_leave();
    for (auto [d, e] : late) h_eglDestroyContext(d, e);
}

/* gl_lock held */
static void glsurf_ref_locked(glsurf *s) { if (s) s->refs++; }
static void detach_wayland_locked(glsurf *s)
{
    if (!s->wayland || s->detached_wls || s->detached_role) { s->ww = nullptr; return; }
    if (s->wl_child) {
        struct tt_wl_child *ch = s->wl_child;
        s->wl_child = nullptr;
        s->detached_wls = tt_wl_child_detach(ch);
    } else if (s->ww && s->wls) {
        s->detached_wls = tt_wl_detach_content_surface(s->ww, s->wls);
        s->wls = nullptr;
    }
    s->ww = nullptr;
}
static void defer_detach_wayland_locked(glsurf *s)
{
    if (!s->wayland || s->detached_wls || s->detached_role) { s->ww = nullptr; return; }
    if (s->wl_child) {
        if (auto *r = tt_wl_defer_detach_child(s->wl_child)) {
            s->wl_child = nullptr;
            s->detached_role = r;
        } else {
            detach_wayland_locked(s);
        }
    } else if (s->ww && s->wls) {
        if (auto *r = tt_wl_defer_detach_content_surface(s->ww, s->wls)) {
            s->wls = nullptr;
            s->detached_role = r;
        } else {
            detach_wayland_locked(s);
        }
    }
    s->ww = nullptr;
}
static void *g_gl_rgba_retired = nullptr;
static glsurf *g_glsurf_retired_head = nullptr;
static uint32_t g_glsurf_retired_pending = 0;
static void gl_drain_retired_all(void);
TT_RETIRE_DRAIN_HOOK(g_gl_retire_drain_hook, gl_drain_retired_all)
static void gl_rgba_repush_retired(void *p)
{
    if (!p) return;
    void *tail = p, *next = nullptr;
    for (;;) {
        memcpy(&next, tail, sizeof next);
        if (!next) break;
        tail = next;
    }
    void *head = __atomic_load_n(&g_gl_rgba_retired, __ATOMIC_RELAXED);
    do { memcpy(tail, &head, sizeof head); }
    while (!__atomic_compare_exchange_n(&g_gl_rgba_retired, &head, p, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_gl_retire_drain_hook);
}
static void gl_rgba_retire(void *p)
{
    if (!p) return;
    void *head = __atomic_load_n(&g_gl_rgba_retired, __ATOMIC_RELAXED);
    do { memcpy(p, &head, sizeof head); }
    while (!__atomic_compare_exchange_n(&g_gl_rgba_retired, &head, p, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_gl_retire_drain_hook);
}
static void glsurf_retire_locked(glsurf *s)
{
    if (!s || s->retired_queued) return;
    s->retired_queued = true;
    s->next_retired = g_glsurf_retired_head;
    g_glsurf_retired_head = s;
    __atomic_store_n(&g_glsurf_retired_pending, 1u, __ATOMIC_RELEASE);
    tt_retire_drain_mark(&g_gl_retire_drain_hook);
}
static void finish_swap_locked(glsurf *s)
{
    if (--s->in_swap != 0) return;
    if (s->detached_role) {
        if (__builtin_expect(tt_unwind_ending, 0)) {
            glsurf_retire_locked(s);
        } else {
            struct tt_wl_detached_role *r = s->detached_role;
            s->detached_role = nullptr;
            s->detached_wls = tt_wl_finish_deferred_detach(r);
        }
    }
    if (s->destroy_waiters > 0) pthread_cond_broadcast(&gl_cond);
}
static void glsurf_teardown_locked(glsurf *s)
{
    EGLDisplay sdpy = s->edpy != EGL_NO_DISPLAY ? s->edpy : dpy;
    if (s->swap_ctx != EGL_NO_CONTEXT) { h_eglDestroyContext(sdpy, s->swap_ctx); s->swap_ctx = EGL_NO_CONTEXT; }
    if (s->gamma) { { tt::NoSuspend ns; tt_gl_gamma_free(s->gamma); } s->gamma = nullptr; }
    if (s->surf != EGL_NO_SURFACE) { h_eglDestroySurface(sdpy, s->surf); s->surf = EGL_NO_SURFACE; }
    if (s->ew) { h_wl_egl_window_destroy(s->ew); s->ew = nullptr; }
    if (s->detached_role) {
        struct tt_wl_detached_role *r = s->detached_role;
        s->detached_role = nullptr;
        void *wls = tt_wl_finish_deferred_detach(r);
        if (wls && !s->detached_wls) s->detached_wls = wls;
        else if (wls) tt_wl_destroy_detached_surface(wls);
    }
    if (s->wl_child) {
        struct tt_wl_child *ch = s->wl_child;
        s->wl_child = nullptr;
        tt_wl_child_destroy(ch);
    }
    if (s->detached_wls) {
        void *wls = s->detached_wls;
        s->detached_wls = nullptr;
        tt_wl_destroy_detached_surface(wls);
    } else if (s->wls && s->ww) {
        void *wls = tt_wl_detach_content_surface(s->ww, s->wls);
        s->wls = nullptr;
        if (wls) tt_wl_destroy_detached_surface(wls);
    }
    free(s->front_px); s->front_px = nullptr; s->front_bytes = 0;
    free(s->peer_px); s->peer_px = nullptr; s->peer_bytes = 0;
    /* keep s itself allocated so any late Wayland frame callback can safely increment frame_seq */
}
static void glsurf_unref_locked(glsurf *s)
{
    if (!s || --s->refs > 0) return;
    if (__builtin_expect(tt_unwind_ending, 0)) {
        glsurf_retire_locked(s);
        return;
    }
    glsurf_teardown_locked(s);
}
static void gl_drain_retired_all(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_gl_rgba_retired, __ATOMIC_ACQUIRE) &&
                         !__atomic_load_n(&g_glsurf_retired_pending, __ATOMIC_ACQUIRE), 1))
        return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_gl_retire_drain_hook);
        return;
    }
    if (__atomic_load_n(&g_gl_rgba_retired, __ATOMIC_ACQUIRE)) {
        tt::UnwindUndo repush_u(nullptr, gl_rgba_repush_retired, /*at_end=*/true);
        void *list = nullptr;
        {
            tt::NoStop ns;
            list = __atomic_exchange_n(&g_gl_rgba_retired, (void *)nullptr, __ATOMIC_ACQ_REL);
            repush_u.held(list);
        }
        while (list) {
            void *cur = list;
            {
                tt::NoStop ns;
                memcpy(&list, cur, sizeof list);
                repush_u.held(list);
            }
            free(cur);
        }
        repush_u.end();
    }
    if (__atomic_load_n(&g_glsurf_retired_pending, __ATOMIC_ACQUIRE)) {
        tt::SysvScopedLock l(gl_lock);
        while (glsurf *s = g_glsurf_retired_head) {
            g_glsurf_retired_head = s->next_retired;
            s->next_retired = nullptr;
            s->retired_queued = false;
            if (s->in_swap == 0 && s->detached_role) {
                struct tt_wl_detached_role *r = s->detached_role;
                s->detached_role = nullptr;
                void *wls = tt_wl_finish_deferred_detach(r);
                if (wls && !s->detached_wls) s->detached_wls = wls;
                else if (wls) tt_wl_destroy_detached_surface(wls);
            }
            if (s->refs == 0) glsurf_teardown_locked(s);
        }
        __atomic_store_n(&g_glsurf_retired_pending, 0u, __ATOMIC_RELEASE);
    }
}
static void glsurf_ref_undo(void *p)
{
    auto *s = static_cast<glsurf *>(p);
    if (!s) return;
    tt::PlainLock l(gl_lock);
    glsurf_unref_locked(s);
}
static void glsurf_in_swap_undo(void *p)
{
    auto *s = static_cast<glsurf *>(p);
    if (!s) return;
    tt::PlainLock l(gl_lock);
    finish_swap_locked(s);
}
static void glsurf_swap_undo(void *p)
{
    auto *s = static_cast<glsurf *>(p);
    if (!s) return;
    tt::PlainLock l(gl_lock);
    finish_swap_locked(s);
    glsurf_unref_locked(s);
}
static void gl_rgba_free_undo(void *p)
{
    if (!p) return;
    if (__builtin_expect(tt_unwind_ending || tt_nosuspend != 0, 0)) {
        gl_rgba_retire(p);
        return;
    }
    free(p);
}

static bool gl_ctx_has_host_ext(const char *tok)
{
    if (!cur_ctx || !tok) return false;
    tt::NoSuspend ns;
    bool has = false;
    auto get_str = __atomic_load_n(&real_glGetString, __ATOMIC_ACQUIRE);
    auto get_stri = __atomic_load_n(&real_glGetStringi, __ATOMIC_ACQUIRE);
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    int major = 0;
    if (get_str) {
        const char *ver = (const char *)get_str(0x1F02 /* GL_VERSION */);
        if (ver) {
            while (*ver && (*ver < '0' || *ver > '9')) ver++;
            major = atoi(ver);
        }
    }
    if (major >= 3 && get_stri && get_iv) {
        /* GL 3.0+ (including 3.2+ Core Profile): glGetString(GL_EXTENSIONS) would set GL_INVALID_ENUM. */
        GLint num_ext = 0;
        get_iv(0x821D /* GL_NUM_EXTENSIONS */, &num_ext);
        for (GLint i = 0; i < num_ext; i++) {
            const char *e = (const char *)get_stri(0x1F03 /* GL_EXTENSIONS */, (GLuint)i);
            if (e && !strcmp(e, tok)) { has = true; break; }
        }
    } else if (get_str) {
        const char *ext = (const char *)get_str(0x1F03 /* GL_EXTENSIONS */);
        if (ext) {
            const size_t n = strlen(tok);
            for (const char *p = ext; (p = strstr(p, tok)); p += n) {
                if ((p == ext || p[-1] == ' ') && (p[n] == '\0' || p[n] == ' ')) { has = true; break; }
            }
        }
    }
    return has;
}
/* Stage host libGL.so string pointers into < 2 GiB guest heap on i386 (never leak >= 2 GiB pointers). */
static const GLubyte *gl_stage_guest_str(const GLubyte *src)
{
    if (!src) return nullptr;
#ifdef __x86_64__
    return src;
#else
    if ((uintptr_t)src <= tt_probe_user_max()) return src;
    if (cur_ctx) {
        auto it = cur_ctx->guest_str_map.find(src);
        if (it != cur_ctx->guest_str_map.end() && strcmp(it->second, (const char *)src) == 0)
            return (const GLubyte *)it->second;
        size_t len = strlen((const char *)src) + 1u;
        if (!tt::try_vec_grow(cur_ctx->guest_str_owned, cur_ctx->guest_str_owned.size() + 1u)) {
            gl_set_pending_error(GL_OUT_OF_MEMORY);
            return nullptr;
        }
        char *copy = (char *)tt_heap_alloc(len, false);
        if (!copy) {
            gl_set_pending_error(GL_OUT_OF_MEMORY);
            return nullptr;
        }
        memcpy(copy, src, len);
        cur_ctx->guest_str_owned.push_back(copy);
        if (it != cur_ctx->guest_str_map.end()) it->second = copy;
        else if (tt::try_hash_insert_probe(cur_ctx->guest_str_map)) cur_ctx->guest_str_map.emplace(src, copy);
        return (const GLubyte *)copy;
    }
    static pthread_mutex_t orphan_str_lock = PTHREAD_MUTEX_INITIALIZER;
    static std::unordered_map<const GLubyte *, char *> orphan_str_map;
    tt::SysvScopedLock l(orphan_str_lock);
    auto it = orphan_str_map.find(src);
    if (it != orphan_str_map.end() && strcmp(it->second, (const char *)src) == 0)
        return (const GLubyte *)it->second;
    size_t len = strlen((const char *)src) + 1u;
    char *copy = (char *)tt_heap_alloc(len, false);
    if (!copy) return nullptr;
    memcpy(copy, src, len);
    if (it != orphan_str_map.end()) it->second = copy;
    else if (tt::try_hash_insert_probe(orphan_str_map)) orphan_str_map.emplace(src, copy);
    return (const GLubyte *)copy;
#endif
}
/* Back guest-visible static extension strings in < 2 GiB tt_heap_alloc memory (non-LAA i386 safe). */
static const char *gl_guest_static_str(char **slot, const char *lit, size_t len)
{
    char *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (p) return p;
    char *copy = (char *)tt_heap_alloc(len + 1, false);
    if (!copy) return nullptr;
    memcpy(copy, lit, len + 1);
    if (!__atomic_compare_exchange_n(slot, &p, copy, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(copy);
        return p;
    }
    return copy;
}
static void gl_ensure_extra_exts()
{
    if (!cur_ctx || cur_ctx->extra_exts_ready) return;
    cur_ctx->extra_exts_ready = 1;
    static char *s_mem_w32, *s_sem_w32, *s_sem;
    bool has_mem_fd = gl_ctx_has_host_ext("GL_EXT_memory_object_fd");
    bool has_sem_fd = gl_ctx_has_host_ext("GL_EXT_semaphore_fd");
    if (has_mem_fd && !gl_ctx_has_host_ext("GL_EXT_memory_object_win32")) {
        if (const char *s = gl_guest_static_str(&s_mem_w32, "GL_EXT_memory_object_win32", 26))
            cur_ctx->extra_exts[cur_ctx->extra_exts_n++] = s;
    }
    if (has_sem_fd) {
        if (!gl_ctx_has_host_ext("GL_EXT_semaphore_win32")) {
            if (const char *s = gl_guest_static_str(&s_sem_w32, "GL_EXT_semaphore_win32", 22))
                cur_ctx->extra_exts[cur_ctx->extra_exts_n++] = s;
        }
    } else if (has_mem_fd) {
        /* Software renderers (e.g. llvmpipe) expose GL_EXT_memory_object_fd without GL_EXT_semaphore_fd;
         * emulate GL_EXT_semaphore + GL_EXT_semaphore_win32 via Titania KMT sync handles. */
        cur_ctx->sw_gl_sem = 1;
        if (!gl_ctx_has_host_ext("GL_EXT_semaphore")) {
            if (const char *s = gl_guest_static_str(&s_sem, "GL_EXT_semaphore", 16))
                cur_ctx->extra_exts[cur_ctx->extra_exts_n++] = s;
        }
        if (!gl_ctx_has_host_ext("GL_EXT_semaphore_win32")) {
            if (const char *s = gl_guest_static_str(&s_sem_w32, "GL_EXT_semaphore_win32", 22))
                cur_ctx->extra_exts[cur_ctx->extra_exts_n++] = s;
        }
    }
}
static bool gl_ctx_sw_sem()
{
    if (!cur_ctx) return false;
    gl_ensure_extra_exts();
    return cur_ctx->sw_gl_sem != 0;
}
static void gl_sw_sem_gen(GLsizei n, GLuint *ids)
{
    if (n < 0) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    if (n == 0 || !ids || !cur_ctx || !cur_ctx->group) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes)) {
        gl_set_pending_error(GL_OUT_OF_MEMORY); return;
    }
    if (!tt_mem_writable(ids, bytes)) {
        gl_set_pending_error(GL_INVALID_VALUE); return;
    }
    tt::guest_array<GLuint, 16> tmp((size_t)n);
    if (!tmp.p) { gl_set_pending_error(GL_OUT_OF_MEMORY); return; }
    pthread_mutex_lock(&cur_ctx->group->lock);
    bool oom = false;
    GLsizei inserted = 0;
    for (GLsizei i = 0; i < n; i++) {
        GLuint id = 0;
        do { id = cur_ctx->group->next_sw_sem_id++; }
        while (!id || cur_ctx->group->sw_sems_gen.count(id) || cur_ctx->group->sw_sems_live.count(id));
        if (!tt::try_hash_insert_probe(cur_ctx->group->sw_sems_gen)) {
            oom = true;
            break;
        }
        cur_ctx->group->sw_sems_gen.insert(id);
        tmp.p[(size_t)i] = id;
        inserted = i + 1;
    }
    if (oom) {
        for (GLsizei j = 0; j < inserted; j++)
            cur_ctx->group->sw_sems_gen.erase(tmp.p[(size_t)j]);
        pthread_mutex_unlock(&cur_ctx->group->lock);
        gl_set_pending_error(GL_OUT_OF_MEMORY);
        return;
    }
    __atomic_store_n(&cur_ctx->group->has_objects, true, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&cur_ctx->group->lock);
    tmp.write(ids, (size_t)n);
}
static void gl_sw_sem_bind(GLuint id, std::shared_ptr<kmt_sync_obj> sync)
{
    if (!id || !cur_ctx || !cur_ctx->group) return;
    std::shared_ptr<kmt_sync_obj> old_sync;
    bool oom = false;
    pthread_mutex_lock(&cur_ctx->group->lock);
    auto *g = cur_ctx->group.get();
    bool need_gen = g->sw_sems_gen.find(id) == g->sw_sems_gen.end();
    bool need_live = g->sw_sems_live.find(id) == g->sw_sems_live.end();
    auto sync_it = g->sw_sem_syncs.find(id);
    bool need_sync = sync && (sync_it == g->sw_sem_syncs.end());
    size_t probe = 0, part = 0;
    if (need_gen) {
        if (!tt::hash_insert_probe_bytes(g->sw_sems_gen, &part) || !tt::checked_add(probe, part, &probe)) oom = true;
    }
    if (!oom && need_live) {
        if (!tt::hash_insert_probe_bytes(g->sw_sems_live, &part) || !tt::checked_add(probe, part, &probe)) oom = true;
    }
    if (!oom && need_sync) {
        if (!tt::hash_insert_probe_bytes(g->sw_sem_syncs, &part) || !tt::checked_add(probe, part, &probe)) oom = true;
    }
    if (!oom && probe && !tt::try_alloc_probe(probe)) oom = true;
    if (oom) {
        old_sync = std::move(sync);
    } else {
        __atomic_store_n(&g->has_objects, true, __ATOMIC_RELEASE);
        if (need_gen) g->sw_sems_gen.insert(id);
        if (need_live) g->sw_sems_live.insert(id);
        if (sync) {
            if (sync_it != g->sw_sem_syncs.end()) {
                old_sync = std::move(sync_it->second);
                sync_it->second = std::move(sync);
            } else {
                g->sw_sem_syncs.emplace(id, std::move(sync));
            }
        } else if (sync_it != g->sw_sem_syncs.end()) {
            old_sync = std::move(sync_it->second);
            g->sw_sem_syncs.erase(sync_it);
        }
    }
    pthread_mutex_unlock(&cur_ctx->group->lock);
    old_sync.reset();
    if (oom) gl_set_pending_error(GL_OUT_OF_MEMORY);
}
static std::shared_ptr<kmt_sync_obj> gl_sw_sem_sync(GLuint id)
{
    if (!id || !cur_ctx || !cur_ctx->group) return nullptr;
    std::shared_ptr<kmt_sync_obj> s;
    pthread_mutex_lock(&cur_ctx->group->lock);
    auto it = cur_ctx->group->sw_sem_syncs.find(id);
    if (it != cur_ctx->group->sw_sem_syncs.end()) s = it->second;
    pthread_mutex_unlock(&cur_ctx->group->lock);
    return s;
}
static bool gl_sw_sem_del(GLsizei n, const GLuint *ids)
{
    if (n < 0) { gl_set_pending_error(GL_INVALID_VALUE); return false; }
    if (n == 0 || !ids || !cur_ctx || !cur_ctx->group) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes) || !tt_mem_readable(ids, bytes)) {
        gl_set_pending_error(GL_INVALID_VALUE); return false;
    }
    tt::guest_array<GLuint, 16> tmp((size_t)n);
    if (!tmp.p) { gl_set_pending_error(GL_OUT_OF_MEMORY); return false; }
    if (!tmp.read(ids, (size_t)n)) {
        gl_set_pending_error(GL_INVALID_VALUE); return false;
    }
    std::vector<std::shared_ptr<kmt_sync_obj>> drops;
    if (!tt::try_vec_grow(drops, (size_t)n)) {
        gl_set_pending_error(GL_OUT_OF_MEMORY); return false;
    }
    pthread_mutex_lock(&cur_ctx->group->lock);
    for (GLsizei i = 0; i < n; i++) if (GLuint id = tmp.p[i]) {
        cur_ctx->group->sw_sems_gen.erase(id);
        cur_ctx->group->sw_sems_live.erase(id);
        auto it = cur_ctx->group->sw_sem_syncs.find(id);
        if (it != cur_ctx->group->sw_sem_syncs.end()) {
            drops.push_back(std::move(it->second));
            cur_ctx->group->sw_sem_syncs.erase(it);
        }
    }
    pthread_mutex_unlock(&cur_ctx->group->lock);
    return true;
}
static GLboolean gl_sw_sem_is(GLuint id)
{
    if (!id || !cur_ctx || !cur_ctx->group) return GL_FALSE;
    pthread_mutex_lock(&cur_ctx->group->lock);
    bool ok = cur_ctx->group->sw_sems_live.count(id) != 0;
    pthread_mutex_unlock(&cur_ctx->group->lock);
    return ok ? GL_TRUE : GL_FALSE;
}
static int gl_extra_ext_count()
{
    gl_ensure_extra_exts();
    return cur_ctx ? (int)cur_ctx->extra_exts_n : 0;
}
static const GLubyte *gl_extra_ext_str(const GLubyte *base)
{
    gl_ensure_extra_exts();
    if (!cur_ctx || !cur_ctx->extra_exts_n) return gl_stage_guest_str(base);
    if (!cur_ctx->ext_str_cache) {
        size_t blen = strlen((const char *)base);
        size_t total = blen;
        bool need_sp = blen > 0 && ((const char *)base)[blen - 1] != ' ';
        for (uint8_t i = 0; i < cur_ctx->extra_exts_n; i++) {
            size_t elen = strlen(cur_ctx->extra_exts[i]);
            if (need_sp) total++;
            total += elen;
            need_sp = true;
        }
        char *buf = (char *)tt_heap_alloc(total + 1, false);
        if (!buf) { gl_set_pending_error(GL_OUT_OF_MEMORY); return nullptr; }
        char *q = buf;
        memcpy(q, base, blen); q += blen;
        need_sp = blen > 0 && ((const char *)base)[blen - 1] != ' ';
        for (uint8_t i = 0; i < cur_ctx->extra_exts_n; i++) {
            size_t elen = strlen(cur_ctx->extra_exts[i]);
            if (need_sp) *q++ = ' ';
            memcpy(q, cur_ctx->extra_exts[i], elen); q += elen;
            need_sp = true;
        }
        *q = '\0';
        cur_ctx->ext_str_cache = buf;
    }
    return (const GLubyte *)cur_ctx->ext_str_cache;
}
static const GLubyte *gl_extra_ext_at(GLuint index)
{
    gl_ensure_extra_exts();
    if (!cur_ctx || !cur_ctx->extra_exts_n) return nullptr;
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    GLint num_ext = 0;
    if (get_iv) get_iv(0x821D /* GL_NUM_EXTENSIONS */, &num_ext);
    if (num_ext >= 0 && index >= (GLuint)num_ext && index - (GLuint)num_ext < cur_ctx->extra_exts_n)
        return (const GLubyte *)cur_ctx->extra_exts[index - (GLuint)num_ext];
    return nullptr;
}
static bool gl_ctx_has_ext(const char *tok)
{
    if (!cur_ctx || !tok) return false;
    gl_ensure_extra_exts();
    for (uint8_t i = 0; i < cur_ctx->extra_exts_n; i++) if (!strcmp(cur_ctx->extra_exts[i], tok)) return true;
    return gl_ctx_has_host_ext(tok);
}
static bool gl_ctx_has_win32_mem_ext()
{
    if (!cur_ctx) return false;
    if (cur_ctx->win32_mem_ext >= 0) return cur_ctx->win32_mem_ext != 0;
    bool has = gl_ctx_has_ext("GL_EXT_memory_object_win32");
    cur_ctx->win32_mem_ext = has ? 1 : 0;
    return has;
}
static __thread glsurf *cur_draw, *cur_read;
static bool gl_skip_wl_pbuf_flush()
{
    /* Mesa's dri2_wl_swrast_put_image2 dereferences dri2_surf->current->data (NULL+0x40)
     * when glFinish/glFlush flushes an EGL pbuffer created on EGL_PLATFORM_WAYLAND_KHR. */
    return gl_wayland && cur_ctx && cur_ctx->edpy == dpy && cur_draw && !cur_draw->wayland;
}

static void gl_set_pending_error(GLenum err)
{
    if (cur_ctx && cur_ctx->pending_gl_error == GL_NO_ERROR)
        cur_ctx->pending_gl_error = err;
}
static GLenum gl_take_pending_error()
{
    if (!cur_ctx || cur_ctx->pending_gl_error == GL_NO_ERROR) return GL_NO_ERROR;
    GLenum e = cur_ctx->pending_gl_error;
    cur_ctx->pending_gl_error = GL_NO_ERROR;
    return e;
}
static bool gl_is_wl_single_buf(bool is_read)
{
    glsurf *s = is_read ? cur_read : cur_draw;
    return cur_ctx && cur_ctx->api == EGL_OPENGL_API && !cur_ctx->is_peer && !cur_ctx->is_bitmap &&
           s && s->wayland && s->fmt > 0 && (size_t)s->fmt <= fmts.size() && !fmts[s->fmt - 1].dbl;
}
static GLint gl_fbo_binding(bool is_read)
{
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    GLint fb = 0;
    if (get_iv) { tt::NoSuspend ns; get_iv(is_read ? GL_READ_FRAMEBUFFER_BINDING : GL_DRAW_FRAMEBUFFER_BINDING, &fb); }
    return fb;
}
static bool gl_ctx_is_core() { return cur_ctx && (cur_ctx->is_core || cur_ctx->api == EGL_OPENGL_ES_API); }
static void gl_sb_set_draw(GLenum mode) { if (cur_ctx) cur_ctx->sb_draw_buf = mode; }
static void gl_sb_set_read(GLenum mode) { if (cur_ctx) cur_ctx->sb_read_buf = mode; }
static bool gl_ctx_is_es2()
{
    if (!cur_ctx || cur_ctx->api != EGL_OPENGL_ES_API) return false;
    for (size_t i = 0; i + 1 < cur_ctx->attrs.size() && cur_ctx->attrs[i] != EGL_NONE; i += 2)
        if (cur_ctx->attrs[i] == EGL_CONTEXT_MAJOR_VERSION) return cur_ctx->attrs[i + 1] < 3;
    return true;
}
static bool gl_override_state_int(GLenum pname, GLint *out)
{
    if (!cur_ctx || cur_ctx->api != EGL_OPENGL_API) return false;
    if (pname == 0x0C32 /* GL_DOUBLEBUFFER */) {
        int fmt = cur_draw ? cur_draw->fmt : (cur_ctx->is_bitmap ? cur_ctx->fmt : 0);
        if (fmt <= 0 || (size_t)fmt > fmts.size()) return false;
        *out = fmts[fmt - 1].dbl ? 1 : 0;
        return true;
    }
    if ((pname == GL_DRAW_BUFFER || pname == 0x8825 /* GL_DRAW_BUFFER0 */) &&
        gl_is_wl_single_buf(false) && gl_fbo_binding(false) == 0) {
        *out = (GLint)cur_ctx->sb_draw_buf;
        return true;
    }
    if (pname >= 0x8826 /* GL_DRAW_BUFFER1 */ && pname <= 0x8834 /* GL_DRAW_BUFFER15 */ &&
        gl_is_wl_single_buf(false) && gl_fbo_binding(false) == 0) {
        auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
        GLint v = GL_NONE;
        if (get_iv) get_iv(pname, &v);
        *out = (v == GL_BACK || v == GL_BACK_LEFT) ? GL_FRONT_LEFT : v;
        return true;
    }
    if (pname == GL_READ_BUFFER && gl_is_wl_single_buf(true) && gl_fbo_binding(true) == 0) {
        *out = (GLint)cur_ctx->sb_read_buf;
        return true;
    }
    return false;
}
static inline void gl_mark_group_obj(gl_share_group *g)
{
    if (g && !__atomic_load_n(&g->has_objects, __ATOMIC_RELAXED))
        __atomic_store_n(&g->has_objects, true, __ATOMIC_RELEASE);
}
static void gl_mark_shared_obj()
{
    if (cur_ctx) gl_mark_group_obj(cur_ctx->group.get());
}
static void gl_record_fbos(GLsizei n, const GLuint *ids)
{
    if (!cur_ctx || n <= 0 || !ids) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes) || !tt_mem_readable(ids, bytes)) return;
    tt::guest_array<GLuint, 16> copy((size_t)n);
    if (!copy.p) { gl_set_pending_error(GL_OUT_OF_MEMORY); return; }
    if (!copy.read(ids, (size_t)n)) return;
    if (!cur_ctx->is_core && cur_ctx->api != EGL_OPENGL_ES_API) gl_mark_group_obj(cur_ctx->group.get());
    for (GLsizei i = 0; i < n; i++) if (GLuint id = copy.p[i]) {
        if (!cur_ctx->gen_fbos.count(id) && !tt::try_hash_insert_probe(cur_ctx->gen_fbos)) {
            gl_set_pending_error(GL_OUT_OF_MEMORY);
            break;
        }
        cur_ctx->gen_fbos.insert(id);
    }
}
static bool gl_erase_fbos(GLsizei n, const GLuint *ids)
{
    if (!cur_ctx || n <= 0 || !ids) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes) || !tt_mem_readable(ids, bytes)) { gl_set_pending_error(GL_INVALID_VALUE); return false; }
    tt::guest_array<GLuint, 16> copy((size_t)n);
    if (!copy.p) { gl_set_pending_error(GL_OUT_OF_MEMORY); return false; }
    if (!copy.read(ids, (size_t)n)) { gl_set_pending_error(GL_INVALID_VALUE); return false; }
    for (GLsizei i = 0; i < n; i++) cur_ctx->gen_fbos.erase(copy.p[i]);
    return true;
}
static bool gl_has_fbo(GLuint id)
{
    if (!cur_ctx) return false;
    return cur_ctx->gen_fbos.count(id) != 0;
}
static GLuint gl_ext_fbo_real(GLuint id, bool create)
{
    if (!id || !cur_ctx) return id;
    if (!cur_ctx->ext_fbo_map.empty()) {
        auto it = cur_ctx->ext_fbo_map.find(id);
        if (it != cur_ctx->ext_fbo_map.end()) return it->second;
    }
    if (!create) return id;
    auto gen = __atomic_load_n(&real_glGenFramebuffers, __ATOMIC_ACQUIRE);
    if (!gen) gen = __atomic_load_n(&real_glGenFramebuffersEXT, __ATOMIC_ACQUIRE);
    if (!gen) return id;
    GLuint rid = 0;
    gen(1, &rid);
    if (!rid) return id;
    if (!tt::try_hash_insert_probe(cur_ctx->ext_fbo_map)) {
        auto del = __atomic_load_n(&real_glDeleteFramebuffers, __ATOMIC_ACQUIRE);
        if (!del) del = __atomic_load_n(&real_glDeleteFramebuffersEXT, __ATOMIC_ACQUIRE);
        if (del) del(1, &rid);
        gl_set_pending_error(GL_OUT_OF_MEMORY);
        return id;
    }
    cur_ctx->ext_fbo_map.emplace(id, rid);
    return rid;
}
static GLuint gl_bind_fbo_ext(GLuint fb)
{
    bool known = cur_ctx->gen_fbos.count(fb) != 0;
    GLuint real_fb = cur_ctx->is_core ? gl_ext_fbo_real(fb, !known) : fb;
    if (!cur_ctx->is_core && cur_ctx->api != EGL_OPENGL_ES_API) gl_mark_group_obj(cur_ctx->group.get());
    if (!known && tt::try_hash_insert_probe(cur_ctx->gen_fbos)) cur_ctx->gen_fbos.insert(fb);
    return real_fb;
}
static bool gl_ext_fbo_translate_delete(GLsizei n, const GLuint *ids, void (*fn)(GLsizei, const GLuint *))
{
    if (!cur_ctx || n <= 0 || !ids || cur_ctx->ext_fbo_map.empty()) return false;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes) || !tt_mem_readable(ids, bytes)) {
        gl_set_pending_error(GL_INVALID_VALUE);
        return true;
    }
    tt::guest_array<GLuint, 16> copy((size_t)n);
    if (!copy.p) { gl_set_pending_error(GL_OUT_OF_MEMORY); return true; }
    if (!copy.read(ids, (size_t)n)) { gl_set_pending_error(GL_INVALID_VALUE); return true; }
    for (GLsizei i = 0; i < n; i++) {
        GLuint id = copy.p[i];
        cur_ctx->gen_fbos.erase(id);
        auto it = cur_ctx->ext_fbo_map.find(id);
        if (it != cur_ctx->ext_fbo_map.end()) {
            copy.p[i] = it->second;
            cur_ctx->ext_fbo_map.erase(it);
        }
    }
    fn(n, copy.p);
    return true;
}
static void gl_record_rbos(GLsizei n, const GLuint *ids)
{
    if (!cur_ctx || !cur_ctx->group || n <= 0 || !ids) return;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes) || !tt_mem_readable(ids, bytes)) return;
    tt::guest_array<GLuint, 16> copy((size_t)n);
    if (!copy.p) { gl_set_pending_error(GL_OUT_OF_MEMORY); return; }
    if (!copy.read(ids, (size_t)n)) return;
    gl_share_group *g = cur_ctx->group.get();
    tt::SysvScopedLock l(g->lock);
    gl_mark_group_obj(g);
    for (GLsizei i = 0; i < n; i++) {
        if (GLuint id = copy.p[i]) {
            if (!g->gen_rbos.count(id) && !tt::try_hash_insert_probe(g->gen_rbos)) {
                gl_set_pending_error(GL_OUT_OF_MEMORY);
                break;
            }
            g->gen_rbos.insert(id);
        }
    }
}
static bool gl_erase_rbos(GLsizei n, const GLuint *ids)
{
    if (!cur_ctx || !cur_ctx->group || n <= 0 || !ids) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes) || !tt_mem_readable(ids, bytes)) { gl_set_pending_error(GL_INVALID_VALUE); return false; }
    tt::guest_array<GLuint, 16> copy((size_t)n);
    if (!copy.p) { gl_set_pending_error(GL_OUT_OF_MEMORY); return false; }
    if (!copy.read(ids, (size_t)n)) { gl_set_pending_error(GL_INVALID_VALUE); return false; }
    gl_share_group *g = cur_ctx->group.get();
    tt::SysvScopedLock l(g->lock);
    for (GLsizei i = 0; i < n; i++) g->gen_rbos.erase(copy.p[i]);
    return true;
}
static bool gl_bind_rbo(GLuint id, GLuint *out_real)
{
    *out_real = id;
    if (!cur_ctx || !cur_ctx->group) return false;
    gl_share_group *g = cur_ctx->group.get();
    tt::SysvScopedLock l(g->lock);
    if (!g->gen_rbos.count(id)) return false;
    if (!g->ext_rbo_map.empty()) {
        auto it = g->ext_rbo_map.find(id);
        if (it != g->ext_rbo_map.end()) *out_real = it->second;
    }
    return true;
}
static GLuint gl_bind_rbo_ext(GLuint id)
{
    if (!id || !cur_ctx || !cur_ctx->group) return id;
    gl_share_group *g = cur_ctx->group.get();
    bool core = cur_ctx->is_core;
    {
        tt::SysvScopedLock l(g->lock);
        bool known = g->gen_rbos.count(id) != 0;
        if (core && !g->ext_rbo_map.empty()) {
            auto it = g->ext_rbo_map.find(id);
            if (it != g->ext_rbo_map.end()) {
                if (!known && tt::try_hash_insert_probe(g->gen_rbos)) g->gen_rbos.insert(id);
                gl_mark_group_obj(g);
                return it->second;
            }
        }
        if (!core || known) {
            if (!known && tt::try_hash_insert_probe(g->gen_rbos)) g->gen_rbos.insert(id);
            gl_mark_group_obj(g);
            return id;
        }
    }
    auto gen = __atomic_load_n(&real_glGenRenderbuffers, __ATOMIC_ACQUIRE);
    if (!gen) gen = __atomic_load_n(&real_glGenRenderbuffersEXT, __ATOMIC_ACQUIRE);
    GLuint rid = 0;
    if (gen) gen(1, &rid);
    GLuint res = id;
    bool delete_dup = false;
    {
        tt::SysvScopedLock l(g->lock);
        if (rid) {
            auto it = g->ext_rbo_map.find(id);
            if (it != g->ext_rbo_map.end()) {
                res = it->second;
                delete_dup = true;
            } else if (tt::try_hash_insert_probe(g->ext_rbo_map)) {
                g->ext_rbo_map.emplace(id, rid);
                res = rid;
                __atomic_store_n(&g->has_ext_rbos, true, __ATOMIC_RELEASE);
            } else {
                delete_dup = true;
                gl_set_pending_error(GL_OUT_OF_MEMORY);
            }
        }
        if (!g->gen_rbos.count(id) && tt::try_hash_insert_probe(g->gen_rbos)) g->gen_rbos.insert(id);
        gl_mark_group_obj(g);
    }
    if (delete_dup) {
        auto del = __atomic_load_n(&real_glDeleteRenderbuffers, __ATOMIC_ACQUIRE);
        if (!del) del = __atomic_load_n(&real_glDeleteRenderbuffersEXT, __ATOMIC_ACQUIRE);
        if (del) del(1, &rid);
    }
    return res;
}
static bool gl_ext_rbo_translate_delete(GLsizei n, const GLuint *ids, void (*fn)(GLsizei, const GLuint *))
{
    if (!cur_ctx || !cur_ctx->group || n <= 0 || !ids) return false;
    gl_share_group *g = cur_ctx->group.get();
    if (!__atomic_load_n(&g->has_ext_rbos, __ATOMIC_ACQUIRE)) return false;
    {
        tt::SysvScopedLock l(g->lock);
        if (g->ext_rbo_map.empty()) {
            __atomic_store_n(&g->has_ext_rbos, false, __ATOMIC_RELEASE);
            return false;
        }
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(GLuint), &bytes) || !tt_mem_readable(ids, bytes)) {
        gl_set_pending_error(GL_INVALID_VALUE);
        return true;
    }
    tt::guest_array<GLuint, 16> copy((size_t)n);
    if (!copy.p) { gl_set_pending_error(GL_OUT_OF_MEMORY); return true; }
    if (!copy.read(ids, (size_t)n)) { gl_set_pending_error(GL_INVALID_VALUE); return true; }
    {
        tt::SysvScopedLock l(g->lock);
        for (GLsizei i = 0; i < n; i++) {
            GLuint id = copy.p[i];
            g->gen_rbos.erase(id);
            auto it = g->ext_rbo_map.find(id);
            if (it != g->ext_rbo_map.end()) {
                copy.p[i] = it->second;
                g->ext_rbo_map.erase(it);
            }
        }
        if (g->ext_rbo_map.empty()) __atomic_store_n(&g->has_ext_rbos, false, __ATOMIC_RELEASE);
    }
    fn(n, copy.p);
    return true;
}
static GLuint gl_alloc_core_legacy_id(GLuint count)
{
    if (!cur_ctx || !cur_ctx->group) return 1;
    GLuint need = count ? count : 1u;
    gl_share_group *g = cur_ctx->group.get();
    tt::SysvScopedLock l(g->lock);
    if (g->next_core_legacy_id == 0 || g->next_core_legacy_id > UINT32_MAX - need)
        g->next_core_legacy_id = 1;
    GLuint base = g->next_core_legacy_id;
    g->next_core_legacy_id += need;
    if (g->next_core_legacy_id == 0) g->next_core_legacy_id = 1;
    return base;
}
static bool gl_ctx_clamp_version(GLenum pname, GLint *p)
{
    if (!cur_ctx || !cur_ctx->report_major) return false;
    if (pname == 0x821B /* GL_MAJOR_VERSION */) { *p = cur_ctx->report_major; return true; }
    if (pname == 0x821C /* GL_MINOR_VERSION */) { *p = cur_ctx->report_minor; return true; }
    return false;
}
static GLsync gl_sync_add(GLsync real_s)
{
    if (!cur_ctx || !cur_ctx->group) return real_s;
    gl_share_group *g = cur_ctx->group.get();
    {
        tt::SysvScopedLock l(g->lock);
        if (tt::try_hash_insert_probe(g->syncs)) {
            __atomic_store_n(&g->has_objects, true, __ATOMIC_RELEASE);
            uintptr_t id = g->next_sync++;
            g->syncs.emplace(id, real_s);
            return (GLsync)id;
        }
    }
    if (auto del = __atomic_load_n(&real_glDeleteSync, __ATOMIC_ACQUIRE)) del(real_s);
    gl_set_pending_error(GL_OUT_OF_MEMORY);
    return nullptr;
}
static GLsync gl_sync_lookup(GLsync guest_s, bool erase)
{
    if (!cur_ctx || !cur_ctx->group) return nullptr;
    gl_share_group *g = cur_ctx->group.get();
    tt::SysvScopedLock l(g->lock);
    auto it = g->syncs.find((uintptr_t)guest_s);
    GLsync rs = it != g->syncs.end() ? it->second : nullptr;
    if (erase && it != g->syncs.end()) g->syncs.erase(it);
    return rs;
}

/* Core-safe RGBA8 upload via temporary texture + FBO + glBlitFramebuffer (no compat APIs or raster pos). */
static void gl_upload_rgba_buffer_core(int w, int h, const uint8_t *rgba)
{
    tt::NoSuspend ns;
    if (!cur_ctx || cur_ctx->api == EGL_OPENGL_ES_API) return;
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    auto get_bv = __atomic_load_n(&real_glGetBooleanv, __ATOMIC_ACQUIRE);
    auto bind_fb = __atomic_load_n(&real_glBindFramebuffer, __ATOMIC_ACQUIRE);
    auto gen_fb = __atomic_load_n(&real_glGenFramebuffers, __ATOMIC_ACQUIRE);
    auto del_fb = __atomic_load_n(&real_glDeleteFramebuffers, __ATOMIC_ACQUIRE);
    auto bind_buf = __atomic_load_n(&real_glBindBuffer, __ATOMIC_ACQUIRE);
    auto draw_buf = __atomic_load_n(&real_glDrawBuffer, __ATOMIC_ACQUIRE);
    auto gen_tex = __atomic_load_n(&real_glGenTextures, __ATOMIC_ACQUIRE);
    auto bind_tex = __atomic_load_n(&real_glBindTexture, __ATOMIC_ACQUIRE);
    auto blit_fb = __atomic_load_n(&real_glBlitFramebuffer, __ATOMIC_ACQUIRE);
    if (!get_iv || !bind_fb || !gen_fb || !del_fb || !gen_tex || !bind_tex || !blit_fb || !p_glPixelStorei ||
        !p_glTexImage2D || (void *)p_glTexImage2D == (void *)gl_noop ||
        !p_glFramebufferTexture2D || (void *)p_glFramebufferTexture2D == (void *)gl_noop ||
        !p_glDeleteTextures || (void *)p_glDeleteTextures == (void *)gl_noop)
        return;

    GLint read_fbo = 0, draw_fbo = 0, unpack_pbo = 0, tex2d = 0, prev_db = -1;
    GLint ua = 4, url = 0, usp = 0, usr = 0, uswap = 0, ulsb = 0;
    GLboolean cm[4] = { GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE };
    get_iv(GL_READ_FRAMEBUFFER_BINDING, &read_fbo);
    get_iv(GL_DRAW_FRAMEBUFFER_BINDING, &draw_fbo);
    get_iv(GL_PIXEL_UNPACK_BUFFER_BINDING, &unpack_pbo);
    get_iv(GL_TEXTURE_BINDING_2D, &tex2d);
    get_iv(GL_UNPACK_ALIGNMENT, &ua);
    get_iv(GL_UNPACK_ROW_LENGTH, &url);
    get_iv(GL_UNPACK_SKIP_PIXELS, &usp);
    get_iv(GL_UNPACK_SKIP_ROWS, &usr);
    get_iv(GL_UNPACK_SWAP_BYTES, &uswap);
    get_iv(GL_UNPACK_LSB_FIRST, &ulsb);
    if (get_bv) get_bv(GL_COLOR_WRITEMASK, cm);
    bool en_sc = p_glIsEnabled(GL_SCISSOR_TEST) != 0;
    bool en_di = p_glIsEnabled(GL_DITHER) != 0;
    bool en_srgb = p_glIsEnabled(0x8DB9 /* GL_FRAMEBUFFER_SRGB */) != 0;

    if (draw_fbo) bind_fb(GL_DRAW_FRAMEBUFFER, 0);
    GLenum want_db = 0;
    if (draw_buf) {
        get_iv(GL_DRAW_BUFFER, &prev_db);
        GLboolean drv_dbl = GL_FALSE;
        if (get_bv) get_bv(GL_DOUBLEBUFFER, &drv_dbl);
        want_db = drv_dbl ? GL_BACK : GL_FRONT;
        if ((GLenum)prev_db != want_db) draw_buf(want_db);
    }
    if (unpack_pbo && bind_buf) bind_buf(GL_PIXEL_UNPACK_BUFFER, 0);
    p_glDisable(GL_SCISSOR_TEST);
    p_glDisable(GL_DITHER);
    if (en_srgb) p_glDisable(0x8DB9);
    p_glColorMask(GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE);
    p_glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
    p_glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    p_glPixelStorei(GL_UNPACK_SKIP_PIXELS, 0);
    p_glPixelStorei(GL_UNPACK_SKIP_ROWS, 0);
    p_glPixelStorei(GL_UNPACK_SWAP_BYTES, 0);
    p_glPixelStorei(GL_UNPACK_LSB_FIRST, 0);

    GLuint tex = 0, fbo = 0;
    gen_tex(1, &tex);
    gen_fb(1, &fbo);
    if (tex && fbo) {
        bind_tex(GL_TEXTURE_2D, tex);
        p_glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
        bind_fb(GL_READ_FRAMEBUFFER, fbo);
        p_glFramebufferTexture2D(GL_READ_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, tex, 0);
        blit_fb(0, 0, w, h, 0, 0, w, h, GL_COLOR_BUFFER_BIT, GL_NEAREST);
    }
    bind_fb(GL_READ_FRAMEBUFFER, (GLuint)read_fbo);
    if (fbo) del_fb(1, &fbo);
    bind_tex(GL_TEXTURE_2D, (GLuint)tex2d);
    if (tex) p_glDeleteTextures(1, &tex);

    p_glPixelStorei(GL_UNPACK_ALIGNMENT, ua);
    p_glPixelStorei(GL_UNPACK_ROW_LENGTH, url);
    p_glPixelStorei(GL_UNPACK_SKIP_PIXELS, usp);
    p_glPixelStorei(GL_UNPACK_SKIP_ROWS, usr);
    p_glPixelStorei(GL_UNPACK_SWAP_BYTES, uswap);
    p_glPixelStorei(GL_UNPACK_LSB_FIRST, ulsb);
    if (unpack_pbo && bind_buf) bind_buf(GL_PIXEL_UNPACK_BUFFER, (GLuint)unpack_pbo);
    p_glColorMask(cm[0], cm[1], cm[2], cm[3]);
    if (en_sc) p_glEnable(GL_SCISSOR_TEST);
    if (en_di) p_glEnable(GL_DITHER);
    if (en_srgb) p_glEnable(0x8DB9);
    if (draw_buf && want_db && prev_db >= 0 && (GLenum)prev_db != want_db) draw_buf((GLenum)prev_db);
    if (draw_fbo) bind_fb(GL_DRAW_FRAMEBUFFER, (GLuint)draw_fbo);
}

/* Upload a GL RGBA8 buffer (bottom-up, w x h) into the current default framebuffer. */
static void gl_upload_rgba_buffer(int w, int h, const uint8_t *rgba)
{
    tt::NoSuspend ns;
    if (!cur_ctx || w <= 0 || h <= 0 || !rgba) return;
    if (cur_ctx->is_core || cur_ctx->api == EGL_OPENGL_ES_API) {
        gl_upload_rgba_buffer_core(w, h, rgba);
        return;
    }
    if (!p_glDrawPixels || !p_glWindowPos2i || !p_glPixelStorei) return;
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    auto get_bv = __atomic_load_n(&real_glGetBooleanv, __ATOMIC_ACQUIRE);
    auto get_fv = __atomic_load_n(&real_glGetFloatv, __ATOMIC_ACQUIRE);
    auto bind_fb = __atomic_load_n(&real_glBindFramebuffer, __ATOMIC_ACQUIRE);
    auto bind_buf = __atomic_load_n(&real_glBindBuffer, __ATOMIC_ACQUIRE);
    auto draw_buf = __atomic_load_n(&real_glDrawBuffer, __ATOMIC_ACQUIRE);
    GLint draw_fbo = 0, unpack_pbo = 0, cur_prog = 0, prev_db = -1;
    GLint ua = 4, url = 0, usp = 0, usr = 0, uswap = 0, ulsb = 0;
    GLboolean cm[4] = { GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE };
    if (get_iv) {
        get_iv(GL_DRAW_FRAMEBUFFER_BINDING, &draw_fbo);
        get_iv(GL_PIXEL_UNPACK_BUFFER_BINDING, &unpack_pbo);
        get_iv(GL_CURRENT_PROGRAM, &cur_prog);
        get_iv(GL_UNPACK_ALIGNMENT, &ua); get_iv(GL_UNPACK_ROW_LENGTH, &url);
        get_iv(GL_UNPACK_SKIP_PIXELS, &usp); get_iv(GL_UNPACK_SKIP_ROWS, &usr);
        get_iv(GL_UNPACK_SWAP_BYTES, &uswap); get_iv(GL_UNPACK_LSB_FIRST, &ulsb);
    }
    if (get_bv) get_bv(GL_COLOR_WRITEMASK, cm);
    if (draw_fbo && bind_fb) bind_fb(GL_DRAW_FRAMEBUFFER, 0);
    GLenum want_db = 0;
    if (get_iv && draw_buf) {
        get_iv(GL_DRAW_BUFFER, &prev_db);
        GLboolean drv_dbl = GL_FALSE;
        if (get_bv) get_bv(GL_DOUBLEBUFFER, &drv_dbl);
        want_db = drv_dbl ? GL_BACK : GL_FRONT;
        if ((GLenum)prev_db != want_db) draw_buf(want_db);
    }
    if (unpack_pbo && bind_buf) bind_buf(GL_PIXEL_UNPACK_BUFFER, 0);
    bool unbind_prog = cur_prog != 0 && p_glUseProgram && (void *)p_glUseProgram != (void *)gl_noop;
    if (unbind_prog) p_glUseProgram(0);
    bool en_dt = p_glIsEnabled(GL_DEPTH_TEST), en_st = p_glIsEnabled(GL_STENCIL_TEST);
    bool en_sc = p_glIsEnabled(GL_SCISSOR_TEST), en_bl = p_glIsEnabled(GL_BLEND);
    bool en_at = p_glIsEnabled(GL_ALPHA_TEST), en_fg = p_glIsEnabled(GL_FOG), en_di = p_glIsEnabled(GL_DITHER);
    p_glDisable(GL_DEPTH_TEST); p_glDisable(GL_STENCIL_TEST); p_glDisable(GL_SCISSOR_TEST);
    p_glDisable(GL_BLEND); p_glDisable(GL_ALPHA_TEST); p_glDisable(GL_FOG); p_glDisable(GL_DITHER);
    p_glColorMask(GL_TRUE, GL_TRUE, GL_TRUE, GL_TRUE);
    p_glPixelStorei(GL_UNPACK_ALIGNMENT, 4); p_glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
    p_glPixelStorei(GL_UNPACK_SKIP_PIXELS, 0); p_glPixelStorei(GL_UNPACK_SKIP_ROWS, 0);
    p_glPixelStorei(GL_UNPACK_SWAP_BYTES, 0); p_glPixelStorei(GL_UNPACK_LSB_FIRST, 0);
    /* Preserve GL_CURRENT_RASTER_POSITION (+ validity) across glWindowPos2i. */
    GLint attr_depth = 0, attr_max = 0;
    if (get_iv) { get_iv(GL_ATTRIB_STACK_DEPTH, &attr_depth); get_iv(GL_MAX_ATTRIB_STACK_DEPTH, &attr_max); }
    bool pushed_cur = (attr_max > 0 && attr_depth < attr_max && p_glPushAttrib && p_glPopAttrib);
    GLfloat saved_rpos[4] = { 0, 0, 0, 1 };
    if (pushed_cur) p_glPushAttrib(GL_CURRENT_BIT);
    else if (get_fv) get_fv(GL_CURRENT_RASTER_POSITION, saved_rpos);
    p_glWindowPos2i(0, 0);
    p_glDrawPixels(w, h, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
    if (pushed_cur) p_glPopAttrib();
    else if (p_glWindowPos3f && (void *)p_glWindowPos3f != (void *)gl_noop) p_glWindowPos3f(saved_rpos[0], saved_rpos[1], saved_rpos[2]);
    p_glPixelStorei(GL_UNPACK_ALIGNMENT, ua); p_glPixelStorei(GL_UNPACK_ROW_LENGTH, url);
    p_glPixelStorei(GL_UNPACK_SKIP_PIXELS, usp); p_glPixelStorei(GL_UNPACK_SKIP_ROWS, usr);
    p_glPixelStorei(GL_UNPACK_SWAP_BYTES, uswap); p_glPixelStorei(GL_UNPACK_LSB_FIRST, ulsb);
    if (unpack_pbo && bind_buf) bind_buf(GL_PIXEL_UNPACK_BUFFER, (GLuint)unpack_pbo);
    if (unbind_prog) p_glUseProgram((GLuint)cur_prog);
    p_glColorMask(cm[0], cm[1], cm[2], cm[3]);
    if (en_dt) p_glEnable(GL_DEPTH_TEST); if (en_st) p_glEnable(GL_STENCIL_TEST);
    if (en_sc) p_glEnable(GL_SCISSOR_TEST); if (en_bl) p_glEnable(GL_BLEND);
    if (en_at) p_glEnable(GL_ALPHA_TEST); if (en_fg) p_glEnable(GL_FOG); if (en_di) p_glEnable(GL_DITHER);
    if (draw_buf && want_db && prev_db >= 0 && (GLenum)prev_db != want_db) draw_buf((GLenum)prev_db);
    if (draw_fbo && bind_fb) bind_fb(GL_DRAW_FRAMEBUFFER, (GLuint)draw_fbo);
}
struct gl_rgba_buf {
    uint8_t *p = nullptr;
    size_t n = 0;
    ~gl_rgba_buf() { free(p); }
    bool alloc(int w, int h, bool zero)
    {
        free(p); p = nullptr; n = 0;
        if (w <= 0 || h <= 0) return false;
        size_t px = 0, bytes = 0;
        if (!tt::checked_mul((size_t)w, (size_t)h, &px) || !tt::checked_mul(px, (size_t)4u, &bytes)) return false;
        size_t alloc_bytes = bytes < sizeof(void *) ? sizeof(void *) : bytes;
        p = (uint8_t *)(zero ? calloc(1, alloc_bytes) : malloc(alloc_bytes));
        if (!p) return false;
        n = bytes;
        return true;
    }
    uint8_t *release(size_t *out_n) { uint8_t *r = p; if (out_n) *out_n = n; p = nullptr; n = 0; return r; }
};
static void gl_bmp_mark_dirty()
{
    if (cur_ctx && cur_ctx->is_bitmap) cur_ctx->bmp_dirty = true;
}
static inline void gl_swap_rb(uint8_t *p)
{
    uint32_t v;
    memcpy(&v, p, 4);
    v = (v & 0xFF00FF00u) | (v >> 16 & 0xFFu) | (v & 0xFFu) << 16;
    memcpy(p, &v, 4);
}
static void gl_bmp_upload_if_needed(bool force_if_kmt)
{
    if (!cur_ctx || !cur_ctx->is_bitmap || !cur_dc) return;
    int bw = cur_ctx->bmp_w, bh = cur_ctx->bmp_h;
    if (bw <= 0 || bh <= 0) return;
    gl_rgba_buf rgba;
    int uw = 0, uh = 0;
    HGDIOBJ cur_hbmp = nullptr;
    {
        gdi_lock_hold g;
        gdi_dc *gdc = gdi_get_dc(cur_dc);
        gdi_bitmap *b = gdc ? gdc->surface : nullptr;
        if (!b || !b->top || b->w <= 0 || b->h <= 0) return;
        cur_hbmp = b->handle;
        bool need = (cur_hbmp != cur_ctx->synced_bmp) || (force_if_kmt && b->kmt && !cur_ctx->bmp_dirty);
        if (!need) return;
        uw = b->w < bw ? b->w : bw;
        uh = b->h < bh ? b->h : bh;
        if (!rgba.alloc(bw, bh, true)) return;
        size_t row_bytes = (size_t)(b->pitch < 0 ? -b->pitch : b->pitch);
        bool bmp16_as_raw32 = (b->bpp == 16 && cur_ctx->bmp_bpp == 32 && (size_t)uw * 4u <= row_bytes);
        const int px = b->bpp == 32 || bmp16_as_raw32 ? 4 : b->bpp == 24 ? 3 : b->bpp == 16 ? 2 : 0;
        const int n = px ? (int)std::min<size_t>((size_t)uw, row_bytes / (size_t)px) : 0;
        for (int y = 0; y < uh; y++) {
            uint8_t *dst = &rgba.p[(size_t)(bh - 1 - y) * (size_t)bw * 4u];
            /* the row as it is, then its pixels in place from the last to the first (they only grow). A guarded copy: the memory
             * is the program's (D3DKMTCreateDCFromMemory), another thread may take it away under our lock (bug: probed, then read) */
            if (!tt_peek_copy(dst, b->top + (ptrdiff_t)y * b->pitch, (size_t)n * (size_t)px)) break;
            for (int x = n - 1; x >= 0; x--) {
                uint8_t *d = dst + x * 4;
                const uint8_t *s = dst + x * px;
                if (px == 4) gl_swap_rb(d);
                else if (px == 2) {
                    unsigned v = (unsigned)s[0] | (unsigned)s[1] << 8, r5 = (v >> 10) & 31, g5 = (v >> 5) & 31, b5 = v & 31;
                    d[0] = (uint8_t)((r5 << 3) | (r5 >> 2));
                    d[1] = (uint8_t)((g5 << 3) | (g5 >> 2));
                    d[2] = (uint8_t)((b5 << 3) | (b5 >> 2));
                    d[3] = 255;
                } else {
                    uint8_t c0 = s[0], c1 = s[1], c2 = s[2];
                    d[0] = c2; d[1] = c1; d[2] = c0; d[3] = 255;
                }
            }
        }
    }
    gl_upload_rgba_buffer(bw, bh, rgba.p);
    cur_ctx->synced_bmp = cur_hbmp;
    cur_ctx->bmp_dirty = false;
}
static bool gl_read_back_rgba(int w, int h, gl_rgba_buf *out);
static void gl_bmp_on_flush()
{
    if (!cur_ctx || !cur_ctx->is_bitmap || !cur_dc) return;
    int bw = cur_ctx->bmp_w, bh = cur_ctx->bmp_h;
    if (bw <= 0 || bh <= 0) return;
    gl_rgba_buf rgba;
    if (!gl_read_back_rgba(bw, bh, &rgba)) return;

    int fmt_bpp = (cur_ctx->fmt > 0 && (size_t)cur_ctx->fmt <= fmts.size()) ? fmts[cur_ctx->fmt - 1].color_bits : 32;
    int pack_bpp = cur_ctx->bmp_bpp;
    {
        gdi_lock_hold g;
        gdi_dc *gdc = gdi_get_dc(cur_dc);
        gdi_bitmap *b = gdc ? gdc->surface : nullptr;
        if (b && b->top && b->w > 0 && b->h > 0) {
            cur_ctx->synced_bmp = b->handle;
            int cw = b->w < bw ? b->w : bw;
            int ch = b->h < bh ? b->h : bh;
            size_t row_bytes = (size_t)(b->pitch < 0 ? -b->pitch : b->pitch);
            const size_t px = (b->bpp == 24) ? 3 : (fmt_bpp == 16 ? 2 : 4);
            const int n = (int)std::min<size_t>((size_t)cw, row_bytes / px);
            for (int y = 0; y < ch; y++) {
                uint8_t *row = &rgba.p[(size_t)(bh - 1 - y) * (size_t)bw * 4u];
                for (int x = 0; x < n; x++) {   /* in place, then a guarded copy (as in gl_bmp_upload_if_needed) */
                    uint8_t *s = row + x * 4;
                    if (px == 3) {
                        uint8_t *d = row + (size_t)x * 3;
                        uint8_t r = s[0], g_ = s[1], bl = s[2];
                        d[0] = bl; d[1] = g_; d[2] = r;
                    } else if (fmt_bpp == 16 || pack_bpp == 16) {
                        /* pack_bpp: a context made on a 16bpp bitmap with a 32bpp pixel format: X1R5G5B5 in 32-bit slots */
                        uint32_t v = (uint32_t)(s[0] >> 3) << 10 | (uint32_t)(s[1] >> 3) << 5 | (uint32_t)(s[2] >> 3);
                        memcpy(row + (size_t)x * px, &v, px);
                    } else gl_swap_rb(s);
                }
                if (!tt_poke_copy(b->top + (ptrdiff_t)y * b->pitch, row, (size_t)n * px)) break;
            }
        }
    }
    cur_ctx->bmp_dirty = false;
}
static bool gl_ctx_is_peer() { return cur_ctx && cur_ctx->is_peer; }
static bool gl_read_back_rgba(int w, int h, gl_rgba_buf *out)
{
    tt::NoSuspend ns;
    if (!cur_ctx) return false;
    auto rp = __atomic_load_n(&real_glReadPixels, __ATOMIC_ACQUIRE);
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    auto get_bv = __atomic_load_n(&real_glGetBooleanv, __ATOMIC_ACQUIRE);
    auto bind_fb = __atomic_load_n(&real_glBindFramebuffer, __ATOMIC_ACQUIRE);
    auto bind_buf = __atomic_load_n(&real_glBindBuffer, __ATOMIC_ACQUIRE);
    auto read_buf = __atomic_load_n(&real_glReadBuffer, __ATOMIC_ACQUIRE);
    if (!rp || !p_glPixelStorei || !out->alloc(w, h, false)) return false;
    bool is_es = (cur_ctx->api == EGL_OPENGL_ES_API);
    bool is_es2 = gl_ctx_is_es2();
    GLint read_fbo = 0, pack_pbo = 0, prev_rb = -1;
    GLint pa = 4, prl = 0, psp = 0, psr = 0, pswap = 0, plsb = 0;
    if (get_iv) {
        get_iv(is_es2 ? GL_FRAMEBUFFER_BINDING : GL_READ_FRAMEBUFFER_BINDING, &read_fbo);
        if (!is_es2) get_iv(GL_PIXEL_PACK_BUFFER_BINDING, &pack_pbo);
        get_iv(GL_PACK_ALIGNMENT, &pa);
        if (!is_es2) {
            get_iv(GL_PACK_ROW_LENGTH, &prl);
            get_iv(GL_PACK_SKIP_PIXELS, &psp);
            get_iv(GL_PACK_SKIP_ROWS, &psr);
        }
        if (!is_es) {
            get_iv(GL_PACK_SWAP_BYTES, &pswap);
            get_iv(GL_PACK_LSB_FIRST, &plsb);
        }
    }
    if (read_fbo && bind_fb) bind_fb(is_es2 ? GL_FRAMEBUFFER : GL_READ_FRAMEBUFFER, 0);
    GLenum want_rb = 0;
    if (!is_es && get_iv && read_buf) {
        get_iv(GL_READ_BUFFER, &prev_rb);
        GLboolean drv_dbl = GL_FALSE;
        GLint draw_fbo = 0;
        get_iv(GL_DRAW_FRAMEBUFFER_BINDING, &draw_fbo);
        if (draw_fbo && bind_fb) bind_fb(GL_DRAW_FRAMEBUFFER, 0);   /* (the answer is the drawn framebuffer's) */
        if (get_bv) get_bv(GL_DOUBLEBUFFER, &drv_dbl);
        if (draw_fbo && bind_fb) bind_fb(GL_DRAW_FRAMEBUFFER, (GLuint)draw_fbo);
        want_rb = drv_dbl ? GL_BACK : GL_FRONT;
        if ((GLenum)prev_rb != want_rb) read_buf(want_rb);
    }
    if (pack_pbo && bind_buf) bind_buf(GL_PIXEL_PACK_BUFFER, 0);
    p_glPixelStorei(GL_PACK_ALIGNMENT, 4);
    if (!is_es2) {
        p_glPixelStorei(GL_PACK_ROW_LENGTH, 0);
        p_glPixelStorei(GL_PACK_SKIP_PIXELS, 0);
        p_glPixelStorei(GL_PACK_SKIP_ROWS, 0);
    }
    if (!is_es) {
        p_glPixelStorei(GL_PACK_SWAP_BYTES, 0);
        p_glPixelStorei(GL_PACK_LSB_FIRST, 0);
    }
    rp(0, 0, w, h, GL_RGBA, GL_UNSIGNED_BYTE, out->p);
    p_glPixelStorei(GL_PACK_ALIGNMENT, pa);
    if (!is_es2) {
        p_glPixelStorei(GL_PACK_ROW_LENGTH, prl);
        p_glPixelStorei(GL_PACK_SKIP_PIXELS, psp);
        p_glPixelStorei(GL_PACK_SKIP_ROWS, psr);
    }
    if (!is_es) {
        p_glPixelStorei(GL_PACK_SWAP_BYTES, pswap);
        p_glPixelStorei(GL_PACK_LSB_FIRST, plsb);
    }
    if (pack_pbo && bind_buf) bind_buf(GL_PIXEL_PACK_BUFFER, (GLuint)pack_pbo);
    if (!is_es && read_buf && want_rb && prev_rb >= 0 && (GLenum)prev_rb != want_rb) read_buf((GLenum)prev_rb);
    if (read_fbo && bind_fb) bind_fb(is_es2 ? GL_FRAMEBUFFER : GL_READ_FRAMEBUFFER, (GLuint)read_fbo);
    return true;
}
/* true: something in p is not of the colour mark; own: what is of that colour is taken from there */
static bool gl_fill_marked(uint8_t *p, size_t n, uint32_t mark, const uint8_t *own)
{
    bool drawn = false;
    for (size_t i = 0; i < n; i += 4) {
        uint32_t v;
        memcpy(&v, p + i, 4);
        if ((v | 0xff000000u) != mark) drawn = true;
        else if (own) memcpy(p + i, own + i, 4);
    }
    return drawn;
}
static void gl_flush_peer_to_surf()
{
    if (!cur_ctx || !cur_ctx->is_peer || !cur_draw) return;
    int w = cur_ctx->peer_w, h = cur_ctx->peer_h;
    if (w <= 0 || h <= 0) return;
    gl_rgba_buf px;
    if (!gl_read_back_rgba(w, h, &px)) return;
    if (cur_ctx->peer_mark && !gl_fill_marked(px.p, px.n, cur_ctx->peer_mark, nullptr)) return;
    uint8_t *old_px = nullptr;
    size_t n = 0;
    uint8_t *np = px.release(&n);
    pthread_mutex_lock(&gl_lock);
    old_px = cur_draw->peer_px;
    cur_draw->peer_px = np;
    cur_draw->peer_bytes = n;
    cur_draw->peer_w = w;
    cur_draw->peer_h = h;
    cur_draw->peer_mark = cur_ctx->peer_mark;
    __atomic_store_n(&cur_draw->peer_skipped, false, __ATOMIC_RELAXED);
    __atomic_add_fetch(&cur_draw->peer_gen, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&gl_lock);
    free(old_px);
}
static bool gl_has_peer_eligible_ctx_locked(const glctx *self)
{
    for (const auto &kv : contexts) {
        const glctx *o = kv.second;
        if (o && o != self && !o->is_bitmap && !o->used && !o->is_shared &&
            (!o->group || o->group.use_count() == 1))
            return true;
    }
    return false;
}
static void gl_snapshot_surf_for_peer(bool rebind = false)
{
    if (!cur_ctx || cur_ctx->is_peer || cur_ctx->is_bitmap || !cur_draw) return;
    int w = 0, h = 0;
    pthread_mutex_lock(&gl_lock);
    w = cur_draw->w;
    h = cur_draw->h;
    int64_t now = tt_vblank_now(), before = cur_draw->peer_ns;
    if (rebind) cur_draw->peer_ns = now;
    /* a loop of frames with no active or peer-eligible contexts: skip full-screen glReadPixels */
    if (rebind && peer_ctx_count == 0 && !gl_has_peer_eligible_ctx_locked(cur_ctx) &&
        before && now - before < 100000000) {
        __atomic_store_n(&cur_draw->peer_skipped, true, __ATOMIC_RELAXED);
        cur_ctx->seen_peer_gen = cur_draw->peer_gen;
        w = 0;
    }
    pthread_mutex_unlock(&gl_lock);
    if (w <= 0 || h <= 0) return;
    gl_rgba_buf px;
    if (!gl_read_back_rgba(w, h, &px)) return;
    uint8_t *old_px = nullptr;
    size_t n = 0;
    uint8_t *np = px.release(&n);
    pthread_mutex_lock(&gl_lock);
    old_px = cur_draw->peer_px;
    cur_draw->peer_px = np;
    cur_draw->peer_bytes = n;
    cur_draw->peer_w = w;
    cur_draw->peer_h = h;
    cur_draw->peer_mark = 0;
    __atomic_store_n(&cur_draw->peer_skipped, false, __ATOMIC_RELAXED);
    cur_draw->peer_waited = false;
    pthread_cond_broadcast(&gl_cond);
    pthread_mutex_unlock(&gl_lock);
    free(old_px);
}
static void gl_save_skipped(bool force = false)
{
    if (!cur_draw || !__atomic_load_n(&cur_draw->peer_skipped, __ATOMIC_RELAXED)) return;
    if (!force && __atomic_load_n(&peer_ctx_count, __ATOMIC_ACQUIRE) == 0) return;
    gl_snapshot_surf_for_peer(false);
}
static void gl_load_peer_from_surf()
{
    if (!cur_ctx || !cur_ctx->is_peer || !cur_draw) return;
    gl_rgba_buf copy;
    int pw = 0, ph = 0;
    pthread_mutex_lock(&gl_lock);
    if (cur_draw->peer_skipped && !cur_draw->peer_waited) {   /* a first thread that draws frames saves it with its next wglMakeCurrent; in vain: not again */
        cur_draw->peer_waited = true;
        struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
        ts.tv_nsec += 100000000L;
        if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
        while (cur_draw->peer_skipped && pthread_cond_clockwait(&gl_cond, &gl_lock, CLOCK_MONOTONIC, &ts) != ETIMEDOUT) {}
    }
    /* shortcut: a loop of frames that stands still for over 100 ms just then: a new unshared context sees next to black, which counts if it
     * blends or reads; it hands over only what it draws. One buffer per window (GFX-10) when a program needs more */
    bool skipped = cur_draw->peer_skipped;
    uint32_t mark = skipped ? 0xff020001u : cur_draw->peer_mark;
    if (skipped && copy.alloc(cur_ctx->peer_w, cur_ctx->peer_h, true)) {
        pw = cur_ctx->peer_w; ph = cur_ctx->peer_h;
        for (size_t i = 0; i < copy.n; i += 4) { copy.p[i] = 1; copy.p[i + 2] = 2; }
    } else if (!skipped && cur_draw->peer_px && cur_draw->peer_bytes && cur_draw->peer_w == cur_ctx->peer_w && cur_draw->peer_h == cur_ctx->peer_h) {
        if (copy.alloc(cur_draw->peer_w, cur_draw->peer_h, false) && copy.n == cur_draw->peer_bytes) {
            memcpy(copy.p, cur_draw->peer_px, copy.n);
            pw = cur_draw->peer_w;
            ph = cur_draw->peer_h;
        }
    }
    pthread_mutex_unlock(&gl_lock);
    if (copy.p && pw > 0 && ph > 0) gl_upload_rgba_buffer(pw, ph, copy.p);
    cur_ctx->peer_mark = mark;
}
static void gl_sync_peer_if_needed()
{
    if (!cur_ctx || cur_ctx->is_peer || !cur_draw) return;
    uint64_t g = __atomic_load_n(&cur_draw->peer_gen, __ATOMIC_ACQUIRE);
    if (g == cur_ctx->seen_peer_gen) return;
    gl_rgba_buf copy, own;
    int pw = 0, ph = 0;
    pthread_mutex_lock(&gl_lock);
    g = __atomic_load_n(&cur_draw->peer_gen, __ATOMIC_ACQUIRE);
    uint32_t mark = cur_draw->peer_mark;
    if (g != cur_ctx->seen_peer_gen && !cur_draw->peer_skipped && cur_draw->peer_px && cur_draw->peer_bytes) {
        if (copy.alloc(cur_draw->peer_w, cur_draw->peer_h, false) && copy.n == cur_draw->peer_bytes) {
            memcpy(copy.p, cur_draw->peer_px, copy.n);
            pw = cur_draw->peer_w;
            ph = cur_draw->peer_h;
        }
    }
    pthread_mutex_unlock(&gl_lock);
    if (copy.p && mark && gl_read_back_rgba(pw, ph, &own)) gl_fill_marked(copy.p, copy.n, mark, own.p);
    if (copy.p && pw > 0 && ph > 0 && (!mark || own.p)) gl_upload_rgba_buffer(pw, ph, copy.p);
    cur_ctx->seen_peer_gen = g;
}
static int gl_swrast_state = -1;
static void gl_detect_swrast_once()
{
    if (__atomic_load_n(&gl_swrast_state, __ATOMIC_ACQUIRE) >= 0) return;
    auto get_str = __atomic_load_n(&p_glGetString, __ATOMIC_ACQUIRE);
    if (!get_str) return;
    const char *rend;
    { tt::NoSuspend ns; rend = (const char *)get_str(0x1F01 /* GL_RENDERER */); }
    if (!rend) return;
    int sw = (strstr(rend, "llvmpipe") || strstr(rend, "softpipe") || strstr(rend, "swrast")) ? 1 : 0;
    __atomic_store_n(&gl_swrast_state, sw, __ATOMIC_RELEASE);
}
static bool gl_sw_exch_begin(glsurf *s, int ew, int eh, bool is_dbl, gl_rgba_buf *back_px)
{
    if (__atomic_load_n(&gl_swrast_state, __ATOMIC_ACQUIRE) != 1 || !cur_ctx || cur_ctx->is_core ||
        cur_ctx->api == EGL_OPENGL_ES_API || cur_ctx->is_peer || cur_draw != s || !is_dbl ||
        ew <= 0 || eh <= 0)
        return false;
    return gl_read_back_rgba(ew, eh, back_px);
}
static void gl_sw_exch_finish(glsurf *s, int ew, int eh, gl_rgba_buf *back_px, tt::UnwindUndo *px_undo = nullptr)
{
    gl_rgba_buf old_front;
    size_t back_n = 0;
    uint8_t *back_p = back_px->release(&back_n);
    uint8_t *stale_p = nullptr;
    pthread_mutex_lock(&gl_lock);
    if (s->front_w == ew && s->front_h == eh && s->front_px && s->front_bytes == back_n) {
        old_front.p = s->front_px;
        old_front.n = s->front_bytes;
    } else {
        stale_p = s->front_px;
        s->front_w = ew;
        s->front_h = eh;
    }
    s->front_px = back_p;
    s->front_bytes = back_n;
    if (px_undo) px_undo->end();
    pthread_mutex_unlock(&gl_lock);
    free(stale_p);
    if (old_front.p || old_front.alloc(ew, eh, true)) gl_upload_rgba_buffer(ew, eh, old_front.p);
}
static void gl_mark_front_exch(bool read_too)
{
    if (cur_draw) __atomic_store_n(&cur_draw->front_exch_needed, true, __ATOMIC_RELEASE);
    if (read_too && cur_read && cur_read != cur_draw)
        __atomic_store_n(&cur_read->front_exch_needed, true, __ATOMIC_RELEASE);
}
static void gl_mark_front_exch_if_default_read()
{
    if (!cur_ctx || cur_ctx->is_core || cur_ctx->api == EGL_OPENGL_ES_API || cur_ctx->is_peer) return;
    bool need_d = cur_draw && !__atomic_load_n(&cur_draw->front_exch_needed, __ATOMIC_RELAXED);
    bool need_r = cur_read && cur_read != cur_draw && !__atomic_load_n(&cur_read->front_exch_needed, __ATOMIC_RELAXED);
    if (!need_d && !need_r) return;
    if (gl_fbo_binding(true) == 0) gl_mark_front_exch(true);
}
static void gl_exchange_front_back(glsurf *s)
{
    if (!cur_ctx || cur_ctx->is_core || cur_ctx->api == EGL_OPENGL_ES_API || cur_ctx->is_peer || cur_draw != s) return;
    if (!__atomic_load_n(&s->front_exch_needed, __ATOMIC_ACQUIRE)) return;
    int w = 0, h = 0;
    bool is_dbl = false;
    pthread_mutex_lock(&gl_lock);
    w = s->w; h = s->h;
    is_dbl = s->fmt > 0 && (size_t)s->fmt <= fmts.size() && fmts[s->fmt - 1].dbl;
    pthread_mutex_unlock(&gl_lock);
    if (!is_dbl || w <= 0 || h <= 0) return;
    gl_rgba_buf back_px;
    if (!gl_read_back_rgba(w, h, &back_px)) return;
    gl_sw_exch_finish(s, w, h, &back_px);
}
static void gl_bmp_before_readpixels()
{
    if (!cur_ctx || !cur_ctx->is_bitmap) return;
    if (cur_ctx->bmp_dirty) gl_bmp_on_flush();
    else gl_bmp_upload_if_needed(true);
}

static void snapshot_gl_state(gl_state_snap *st, uint32_t mask, bool no_compat, bool is_es)
{
    tt::NoSuspend ns;
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    auto get_fv = __atomic_load_n(&real_glGetFloatv, __ATOMIC_ACQUIRE);
    auto get_bv = __atomic_load_n(&real_glGetBooleanv, __ATOMIC_ACQUIRE);
    auto get_dv = __atomic_load_n(&real_glGetDoublev, __ATOMIC_ACQUIRE);
    st->mask = mask;
    if (mask & GL_ENABLE_BIT) {
        st->en_depth_test = p_glIsEnabled(GL_DEPTH_TEST) != 0;
        st->en_cull_face = p_glIsEnabled(GL_CULL_FACE) != 0;
        st->en_blend = p_glIsEnabled(GL_BLEND) != 0;
        st->en_scissor_test = p_glIsEnabled(GL_SCISSOR_TEST) != 0;
        st->en_stencil_test = p_glIsEnabled(GL_STENCIL_TEST) != 0;
        st->en_dither = p_glIsEnabled(GL_DITHER) != 0;
        if (!no_compat) {
            st->en_alpha_test = p_glIsEnabled(GL_ALPHA_TEST) != 0;
            st->en_lighting = p_glIsEnabled(GL_LIGHTING) != 0;
            st->en_normalize = p_glIsEnabled(GL_NORMALIZE) != 0;
            st->en_fog = p_glIsEnabled(GL_FOG) != 0;
            st->en_texture_2d = p_glIsEnabled(GL_TEXTURE_2D) != 0;
        }
    }
    if (mask & GL_DEPTH_BUFFER_BIT) {
        if (get_iv) get_iv(GL_DEPTH_FUNC, &st->depth_func);
        if (get_bv) get_bv(GL_DEPTH_WRITEMASK, &st->depth_writemask);
        if (is_es) {
            GLfloat dc = 1.0f;
            if (get_fv) { get_fv(GL_DEPTH_CLEAR_VALUE, &dc); st->depth_clear = (GLdouble)dc; }
        } else if (get_dv) {
            get_dv(GL_DEPTH_CLEAR_VALUE, &st->depth_clear);
        }
    }
    if (mask & GL_COLOR_BUFFER_BIT) {
        if (get_fv) get_fv(GL_COLOR_CLEAR_VALUE, st->clear_color);
        if (get_bv) get_bv(GL_COLOR_WRITEMASK, st->color_mask);
    }
    if (mask & GL_VIEWPORT_BIT) {
        if (get_iv) get_iv(GL_VIEWPORT, st->viewport);
    }
    if (mask & GL_HINT_BIT) {
        if (get_iv) {
            if (!is_es) {
                get_iv(GL_LINE_SMOOTH_HINT, &st->hint_line);
                get_iv(GL_POLYGON_SMOOTH_HINT, &st->hint_poly);
            }
            if (!no_compat) {
                get_iv(GL_PERSPECTIVE_CORRECTION_HINT, &st->hint_persp);
                get_iv(GL_POINT_SMOOTH_HINT, &st->hint_point);
                get_iv(GL_FOG_HINT, &st->hint_fog);
            }
            st->has_hint_ms_nv = gl_ctx_has_ext("GL_NV_multisample_filter_hint");
            if (st->has_hint_ms_nv) get_iv(0x8534 /* GL_MULTISAMPLE_FILTER_HINT_NV */, &st->hint_ms_nv);
        }
    }
    if ((mask & GL_LIGHTING_BIT) && !no_compat) {
        if (get_iv) {
            get_iv(GL_SHADE_MODEL, &st->shade_model);
            get_iv(GL_LIGHT_MODEL_TWO_SIDE, &st->light_two_side);
        }
        if (get_fv) get_fv(GL_LIGHT_MODEL_AMBIENT, st->light_ambient);
    }
}
static void apply_gl_state(const gl_state_snap &st, bool no_compat, bool is_es)
{
    tt::NoSuspend ns;
    auto set_en = [](GLenum cap, bool on) { if (on) p_glEnable(cap); else p_glDisable(cap); };
    if (st.mask & GL_ENABLE_BIT) {
        set_en(GL_DEPTH_TEST, st.en_depth_test);
        set_en(GL_CULL_FACE, st.en_cull_face);
        set_en(GL_BLEND, st.en_blend);
        set_en(GL_SCISSOR_TEST, st.en_scissor_test);
        set_en(GL_STENCIL_TEST, st.en_stencil_test);
        set_en(GL_DITHER, st.en_dither);
        if (!no_compat) {
            set_en(GL_ALPHA_TEST, st.en_alpha_test);
            set_en(GL_LIGHTING, st.en_lighting);
            set_en(GL_NORMALIZE, st.en_normalize);
            set_en(GL_FOG, st.en_fog);
            set_en(GL_TEXTURE_2D, st.en_texture_2d);
        }
    }
    if (st.mask & GL_DEPTH_BUFFER_BIT) {
        p_glDepthFunc(st.depth_func);
        p_glDepthMask(st.depth_writemask);
        if (is_es) {
            if (p_glClearDepthf && (void *)p_glClearDepthf != (void *)gl_noop)
                p_glClearDepthf((GLfloat)st.depth_clear);
        } else {
            p_glClearDepth(st.depth_clear);
        }
    }
    if (st.mask & GL_COLOR_BUFFER_BIT) {
        p_glClearColor(st.clear_color[0], st.clear_color[1], st.clear_color[2], st.clear_color[3]);
        p_glColorMask(st.color_mask[0], st.color_mask[1], st.color_mask[2], st.color_mask[3]);
    }
    if (st.mask & GL_VIEWPORT_BIT) {
        p_glViewport(st.viewport[0], st.viewport[1], st.viewport[2], st.viewport[3]);
    }
    if (st.mask & GL_HINT_BIT) {
        if (!is_es) {
            p_glHint(GL_LINE_SMOOTH_HINT, st.hint_line);
            p_glHint(GL_POLYGON_SMOOTH_HINT, st.hint_poly);
        }
        if (!no_compat) {
            p_glHint(GL_PERSPECTIVE_CORRECTION_HINT, st.hint_persp);
            p_glHint(GL_POINT_SMOOTH_HINT, st.hint_point);
            p_glHint(GL_FOG_HINT, st.hint_fog);
        }
        if (st.has_hint_ms_nv) p_glHint(0x8534 /* GL_MULTISAMPLE_FILTER_HINT_NV */, st.hint_ms_nv);
    }
    if ((st.mask & GL_LIGHTING_BIT) && !no_compat) {
        p_glShadeModel(st.shade_model);
        p_glLightModelfv(GL_LIGHT_MODEL_AMBIENT, st.light_ambient);
        p_glLightModeli(GL_LIGHT_MODEL_TWO_SIDE, st.light_two_side);
    }
}


static tt_window *top_level(tt_window *w)
{
    for (int i = 0; w && !__atomic_load_n(&w->wl, __ATOMIC_ACQUIRE) && w->parent && i < 64; i++) w = tt_window_get(w->parent);
    return w;
}
static void client_size(HWND hwnd, int *cw, int *ch)
{
    tt_window *w = tt_window_get(hwnd);
    *cw = w ? w->client.right - w->client.left : 1; *ch = w ? w->client.bottom - w->client.top : 1;
    if (*cw < 1) *cw = 1;
    if (*ch < 1) *ch = 1;
}
static EGLSurface make_pbuffer_on(EGLDisplay edpy, EGLConfig cfg, int w, int h)
{
    if (edpy == EGL_NO_DISPLAY || !cfg) return EGL_NO_SURFACE;
    EGLint a[] = { EGL_WIDTH, w, EGL_HEIGHT, h, EGL_NONE, EGL_NONE, EGL_NONE };
    if (has_colorspace && edpy == dpy) { a[4] = EGL_GL_COLORSPACE_KHR; a[5] = EGL_GL_COLORSPACE_SRGB_KHR; }
    EGLSurface s = h_eglCreatePbufferSurface(edpy, cfg, a);
    if (s == EGL_NO_SURFACE && a[4] != EGL_NONE) { a[4] = EGL_NONE; s = h_eglCreatePbufferSurface(edpy, cfg, a); }
    return s;
}
/* gl_lock held: true if s is a detached Wayland surface whose window now belongs to a live toplevel */
static bool glsurf_detached_reattachable_locked(glsurf *s, HWND hwnd)
{
    if (!s || !s->wayland || s->ww || (!s->detached_wls && !s->detached_role)) return false;
    tt_window *w = tt_window_get(hwnd);
    tt_window *top = top_level(w);
    return top && __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) != nullptr;
}
/* the surface of a window (gl_lock held) */
static glsurf *surface_for(HWND hwnd, DWORD *err, EGLDisplay want_edpy = EGL_NO_DISPLAY)
{
    auto it = surfaces.find(hwnd);
    if (it != surfaces.end() && it->second->surf != EGL_NO_SURFACE) {
        glsurf *old = it->second;
        if (!glsurf_detached_reattachable_locked(old, hwnd)) return old;
        /* Window was reparented while bound and now resolves to a live Wayland toplevel:
         * retire the stale detached entry and fall through to create a fresh attached glsurf. */
        __atomic_store_n(&old->dead, true, __ATOMIC_RELEASE);
        old->hwnd = nullptr;
        surfaces.erase(it);
        __atomic_add_fetch(&old->frame_seq, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, &old->frame_seq, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
        glsurf_unref_locked(old);
        it = surfaces.end();
    }
    auto wf = win_format.find(hwnd);
    if (wf == win_format.end()) { *err = ERROR_INVALID_PIXEL_FORMAT; return nullptr; }
    const pixfmt &f = fmts[wf->second - 1];
    glsurf *s = (it != surfaces.end()) ? it->second : new (std::nothrow) glsurf();
    if (!s) { *err = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    s->hwnd = hwnd; s->fmt = wf->second; s->egl_interval = -1; s->tearing_applied = -1; s->presented = false;
    client_size(hwnd, &s->w, &s->h);
    tt_window *w = tt_window_get(hwnd);
    tt_window *top = top_level(w);
    struct tt_wl_window *ww = top ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : nullptr;
    if (gl_wayland && ww && f.has_win_cfg) {
        void *display = NULL;
        bool is_child = w && w != top;
        struct tt_wl_child *ch = is_child ? tt_wl_child_create(ww, hwnd, &display) : nullptr;
        void *wls = is_child ? tt_wl_child_surface(ch) : tt_wl_content_surface(ww, &display);
        if (wls) {
            s->ww = ww;
            s->wl_child = ch;
            s->wls = is_child ? nullptr : wls;
            s->ew = h_wl_egl_window_create(wls, s->w, s->h);
            /* a window is opaque on Windows whatever alpha its pixels have (without this the parent shone through) */
            EGLAttrib a[] = { EGL_GL_COLORSPACE_KHR, EGL_GL_COLORSPACE_SRGB_KHR, f.alpha && has_present_opaque ? 0x31DF /* EGL_PRESENT_OPAQUE_EXT */ : EGL_NONE, EGL_TRUE, EGL_NONE };
            s->surf = h_eglCreatePlatformWindowSurface(dpy, f.cfg, s->ew, has_colorspace ? a : a + 2);
            if (s->surf == EGL_NO_SURFACE && has_colorspace) s->surf = h_eglCreatePlatformWindowSurface(dpy, f.cfg, s->ew, a + 2);
            if (s->surf == EGL_NO_SURFACE) {
                h_wl_egl_window_destroy(s->ew); s->ew = nullptr;
                if (s->wl_child) { tt_wl_child_destroy(s->wl_child); s->wl_child = nullptr; }
                else if (s->wls) {
                    void *d = tt_wl_detach_content_surface(s->ww, s->wls);
                    s->wls = nullptr;
                    if (d) tt_wl_destroy_detached_surface(d);
                }
            } else {
                s->wayland = true; s->edpy = dpy;
                tt_wl_vulkan_set_opaque(ww, wls, true);
                if (!f.dbl && h_eglSurfaceAttrib && h_eglQuerySurface) {
                    h_eglSurfaceAttrib(dpy, s->surf, EGL_SWAP_BEHAVIOR, EGL_BUFFER_PRESERVED);
                    EGLint sb = 0;
                    s->swap_preserved = h_eglQuerySurface(dpy, s->surf, EGL_SWAP_BEHAVIOR, &sb) && sb == EGL_BUFFER_PRESERVED;
                }
            }
        } else if (ch) tt_wl_child_destroy(ch);
    }
    if (s->surf == EGL_NO_SURFACE) {
        EGLDisplay sdpy = (want_edpy != EGL_NO_DISPLAY) ? want_edpy : (pbuf_dpy != EGL_NO_DISPLAY ? pbuf_dpy : dpy);
        EGLConfig scfg = (sdpy == pbuf_dpy && f.sl_cfg) ? f.sl_cfg : (f.pbuf_cfg ? f.pbuf_cfg : f.cfg);
        s->surf = make_pbuffer_on(sdpy, scfg, s->w, s->h);
        if (s->surf != EGL_NO_SURFACE) s->edpy = sdpy;
    }
    if (s->surf == EGL_NO_SURFACE) {
        static unsigned nlog;
        if (__builtin_expect(tt_debug, 0)) gl_log_capped(&nlog, "surface_for(%p) failed: EGL error %#x (wayland=%d top=%p)", hwnd, h_eglGetError(), (int)gl_wayland, top);
        TT_FIXME("OpenGL: no surface for window %p (EGL error %#x)\n", hwnd, h_eglGetError());
        if (it == surfaces.end()) delete s;
        *err = ERROR_INVALID_PIXEL_FORMAT;
        return nullptr;
    }
    if (it == surfaces.end()) {
        if (!tt::try_hash_insert_probe(surfaces)) {
            EGLDisplay sdpy = s->edpy != EGL_NO_DISPLAY ? s->edpy : dpy;
            h_eglDestroySurface(sdpy, s->surf);
            s->surf = EGL_NO_SURFACE;
            if (s->ew) { h_wl_egl_window_destroy(s->ew); s->ew = nullptr; }
            if (s->wl_child) { tt_wl_child_destroy(s->wl_child); s->wl_child = nullptr; }
            else if (s->wls && s->ww) {
                void *d = tt_wl_detach_content_surface(s->ww, s->wls);
                s->wls = nullptr;
                if (d) tt_wl_destroy_detached_surface(d);
            }
            delete s;
            *err = ERROR_NOT_ENOUGH_MEMORY;
            return nullptr;
        }
        surfaces[hwnd] = s;
    }
    return s;
}
/* gl_lock held: sync a child GL subsurface's parent (reparenting), position, and visibility.
 * Returns true if the child (and every ancestor up to its toplevel) is currently visible. */
static bool sync_child_locked(glsurf *s)
{
    if (!s || !s->wl_child || !s->hwnd) return false;
    tt_window *w = tt_window_get(s->hwnd);
    tt_window *top = top_level(w);
    struct tt_wl_window *nww = (w && top) ? __atomic_load_n(&top->wl, __ATOMIC_ACQUIRE) : nullptr;
    s->ww = nww;
    return tt_wl_child_sync(s->wl_child, nww);
}
/* follow the window size (gl_lock held). Pbuffers are recreated; returns true when the EGL
 * surface changed and has to be made current again. */
static bool track_size(glsurf *s)
{
    if (!s || s->dead || !s->hwnd || s->surf == EGL_NO_SURFACE) return false;
    if (s->wayland && s->wl_child) sync_child_locked(s);
    int w, h; client_size(s->hwnd, &w, &h);
    if (w == s->w && h == s->h) return false;
    if (s->wayland) { s->w = w; s->h = h; if (s->ew) h_wl_egl_window_resize(s->ew, w, h, 0, 0); return false; }
    EGLDisplay sdpy = s->edpy != EGL_NO_DISPLAY ? s->edpy : dpy;
    const pixfmt &pf = fmts[s->fmt - 1];
    EGLConfig scfg = (sdpy == pbuf_dpy && pf.sl_cfg) ? pf.sl_cfg : (pf.pbuf_cfg ? pf.pbuf_cfg : pf.cfg);
    EGLSurface n = make_pbuffer_on(sdpy, scfg, w, h);
    if (n == EGL_NO_SURFACE) return false;
    h_eglDestroySurface(sdpy, s->surf);   /* deferred by EGL while current */
    s->surf = n;
    s->w = w; s->h = h;
    return true;
}
extern void tt_wl_vulkan_set_presented(struct tt_wl_window *ww, void *wls, bool presented);
extern void tt_wl_content_set_tearing(struct tt_wl_window *ww, void *wls, bool async);
extern bool tt_wl_can_egl_vsync(struct tt_wl_window *ww);
static EGLSurface egl_surf(glsurf *s) { return s ? s->surf : EGL_NO_SURFACE; }
static BOOL egl_swap_surface(glsurf *s, EGLSurface surf, HWND hw, int want_iv = 0);
static inline void apply_egl_interval(glsurf *s, EGLDisplay edpy, int want_iv)
{
    if (__builtin_expect(__atomic_load_n(&s->egl_interval, __ATOMIC_ACQUIRE) != want_iv, 0)) {
        if (h_eglSwapInterval(edpy, want_iv))
            __atomic_store_n(&s->egl_interval, want_iv, __ATOMIC_RELEASE);
    }
}
static inline void mark_gl_presented_locked(glsurf *s)
{
    if (__builtin_expect(!s->presented, 0) && !s->dead && s->ww && s->wls) {
        s->presented = true;
        tt_wl_vulkan_set_presented(s->ww, s->wls, true);
    }
}
static inline void sync_gl_tearing_locked(glsurf *s, struct tt_wl_window *ww, bool want_async)
{
    int8_t want = want_async ? 1 : 0;
    if (__builtin_expect(s->tearing_applied != want, 0) && ww) {
        void *twls = s->wl_child ? tt_wl_child_surface(s->wl_child) : s->wls;
        if (twls) {
            s->tearing_applied = want;
            tt_wl_content_set_tearing(ww, twls, want_async);
        }
    }
}
static void gl_present_single_buf()
{
    if (!cur_ctx || cur_ctx->is_peer || !cur_draw || !cur_draw->wayland) return;
    glsurf *s = cur_draw;
    if (s->fmt <= 0 || (size_t)s->fmt > fmts.size() || fmts[s->fmt - 1].dbl) return;
    if (gl_fbo_binding(false) != 0) return;
    tt::UnwindUndo swap_undo(nullptr, glsurf_swap_undo, /*at_end=*/true);
    tt::UnwindUndo px_undo(nullptr, gl_rgba_free_undo, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    if (s->dead || !s->ww || s->surf == EGL_NO_SURFACE) { pthread_mutex_unlock(&gl_lock); return; }
    int shown_st = s->wl_child ? (sync_child_locked(s) ? tt_wl_shown_state(s->ww) : 0) : tt_wl_shown_state(s->ww);
    if (shown_st == 0 || (shown_st == 1 && s->preconfig_swapped)) {
        track_size(s);
        pthread_mutex_unlock(&gl_lock);
        return;
    }
    s->preconfig_swapped = (shown_st == 1);
    EGLSurface surf = s->surf;
    HWND hw = s->hwnd;
    int w = s->w, h = s->h;
    bool preserved = s->swap_preserved;
    glsurf_ref_locked(s);
    s->in_swap++;
    swap_undo.held(s);
    pthread_mutex_unlock(&gl_lock);
    const bool gamma_on = __builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0) != 0;
    BOOL swapped;
    {
        gl_rgba_buf saved;
        bool restore = (!preserved || gamma_on) && w > 0 && h > 0 && gl_read_back_rgba(w, h, &saved);
        if (saved.p) px_undo.held(saved.p);
        if (!gamma_on) apply_egl_interval(s, cur_ctx->edpy, 0);
        swapped = gamma_on ? egl_swap_surface(s, surf, hw, 0) : h_eglSwapBuffers(cur_ctx->edpy, surf);
        if (swapped) tt_milestone(TT_MS_FRAME_GL, "frame (OpenGL)");
        if (restore && saved.p) gl_upload_rgba_buffer(w, h, saved.p);
        px_undo.end();
    }
    pthread_mutex_lock(&gl_lock);
    if (swapped) mark_gl_presented_locked(s);
    finish_swap_locked(s);
    track_size(s);
    glsurf_unref_locked(s);
    swap_undo.end();
    pthread_mutex_unlock(&gl_lock);
}
static inline EGLSurface ctx_cur_surf(glctx *c, glsurf *s)
{
    if (!c) return EGL_NO_SURFACE;
    return c->is_bitmap ? c->bmp_surf : c->is_peer ? c->peer_surf : egl_surf(s);
}

static void gl_drain_cross_swap(glsurf *s)
{
    if (!s || !cur_ctx || cur_ctx->is_peer || cur_draw != s) return;
    if (!__atomic_exchange_n(&s->cross_swap_pending, 0, __ATOMIC_ACQ_REL)) return;
    gl_sync_peer_if_needed();
    tt::UnwindUndo swap_undo(nullptr, glsurf_swap_undo, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    if (s->dead || !s->ww || !s->wayland || s->surf == EGL_NO_SURFACE) {
        pthread_mutex_unlock(&gl_lock);
        return;
    }
    EGLSurface surf = s->surf;
    HWND hw = s->hwnd;
    glsurf_ref_locked(s);
    s->in_swap++;
    swap_undo.held(s);
    pthread_mutex_unlock(&gl_lock);
    const bool gamma_on = __builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0) != 0;
    if (!gamma_on) apply_egl_interval(s, cur_ctx->edpy, 0);
    BOOL swapped = gamma_on ? egl_swap_surface(s, surf, hw, 0) : h_eglSwapBuffers(cur_ctx->edpy, surf);
    if (swapped) tt_milestone(TT_MS_FRAME_GL, "frame (OpenGL)");
    pthread_mutex_lock(&gl_lock);
    if (swapped) mark_gl_presented_locked(s);
    finish_swap_locked(s);
    track_size(s);
    glsurf_unref_locked(s);
    swap_undo.end();
    pthread_mutex_unlock(&gl_lock);
}
static void gl_drain_cross_swap_if_pending()
{
    if (__builtin_expect(cur_draw && cur_ctx && !cur_ctx->is_peer &&
                         __atomic_load_n(&cur_draw->cross_swap_pending, __ATOMIC_ACQUIRE) != 0, 0))
        gl_drain_cross_swap(cur_draw);
}
static void gl_claim_late_swap_locked(glsurf *s, glsurf **out_s, EGLSurface *out_surf, HWND *out_hw, tt::UnwindUndo *out_undo = nullptr)
{
    *out_s = nullptr; *out_surf = EGL_NO_SURFACE; *out_hw = nullptr;
    if (!s) return;
    /* Full-barrier Dekker pair with egl_swap_surface(): clear bound_tid before consuming cross_swap_pending
     * via xchg so at most one thread claims the swap and neither thread can miss the other. */
    __atomic_exchange_n(&s->bound_tid, (pid_t)0, __ATOMIC_SEQ_CST);
    if (!s->dead && s->ww && s->wayland && s->surf != EGL_NO_SURFACE &&
        __atomic_exchange_n(&s->cross_swap_pending, 0u, __ATOMIC_SEQ_CST) != 0u) {
        glsurf_ref_locked(s);
        s->in_swap++;
        if (out_undo) out_undo->held(s);
        *out_s = s;
        *out_surf = s->surf;
        *out_hw = s->hwnd;
    }
}
static void gl_finish_late_swap(glsurf *s, EGLSurface surf, HWND hw, tt::UnwindUndo *undo = nullptr)
{
    if (!s) return;
    BOOL ok = egl_swap_surface(s, surf, hw, 0);
    if (ok) tt_milestone(TT_MS_FRAME_GL, "frame (OpenGL)");
    pthread_mutex_lock(&gl_lock);
    if (ok) mark_gl_presented_locked(s);
    finish_swap_locked(s);
    glsurf_unref_locked(s);
    if (undo) undo->end();
    pthread_mutex_unlock(&gl_lock);
}
/* drop the calling thread's current context and surfaces (gl_lock held; caller must finish *late_s off lock) */
static void release_current_locked(glsurf **late_s = nullptr, EGLSurface *late_surf = nullptr, HWND *late_hw = nullptr, tt::UnwindUndo *late_undo = nullptr)
{
    if (late_s) *late_s = nullptr;
    if (late_surf) *late_surf = EGL_NO_SURFACE;
    if (late_hw) *late_hw = nullptr;
    glsurf *od = cur_draw, *or_ = cur_read;
    glsurf *was_bound = (cur_ctx && !cur_ctx->is_peer) ? od : nullptr;
    if (cur_ctx) {
        h_eglBindAPI(cur_ctx->api);
        h_eglMakeCurrent(cur_ctx->edpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        cur_ctx->owner = 0;
    }
    cur_ctx = nullptr; cur_dc = cur_rdc = nullptr; cur_draw = cur_read = nullptr;
    if (was_bound) {
        if (late_s && late_surf && late_hw) gl_claim_late_swap_locked(was_bound, late_s, late_surf, late_hw, late_undo);
        else __atomic_exchange_n(&was_bound->bound_tid, (pid_t)0, __ATOMIC_SEQ_CST);
    }
    glsurf_unref_locked(od);
    glsurf_unref_locked(or_);
}
static void drop_current(bool skip_egl_ops = false);
/* process.cpp: the calling thread ends (before its handle is signalled). Its current context is released, as
 * opengl32 does at thread detach (bug: the context stayed owned by the dead thread id: wglDeleteContext and
 * wglMakeCurrent elsewhere failed with ERROR_BUSY for good). No SetLastError: the TEB may be going. */
void tt_gl_thread_exit(void)
{
    bool was_temp_swap = temp_swap_bound;
    if (was_temp_swap) {
        temp_swap_bound = false;
        if (dpy != EGL_NO_DISPLAY && h_eglMakeCurrent) {
            if (h_eglBindAPI) h_eglBindAPI(EGL_OPENGL_API);
            h_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        }
    }
    if (!cur_ctx) return;
    drop_current(was_temp_swap);
}
static WINAPI TT_NOSP bool valid_dc(HDC dc);
static bool fmts_compatible(int fa, int fb)
{
    if (fa == fb) return true;
    if (fa < 1 || fa > (int)fmts.size() || fb < 1 || fb > (int)fmts.size()) return false;
    const pixfmt &a = fmts[fa - 1], &b = fmts[fb - 1];
    return a.dbl == b.dbl && a.color_bits == b.color_bits && a.alpha == b.alpha &&
           a.depth == b.depth && a.stencil == b.stencil && a.samples == b.samples;
}
static void drop_current(bool skip_egl_ops)
{
    if (!skip_egl_ops) {
        if (cur_ctx && cur_ctx->is_peer) gl_flush_peer_to_surf();
        if (cur_ctx && !cur_ctx->is_peer && cur_draw) gl_drain_cross_swap_if_pending();
    }
    glsurf *was_bound = (cur_ctx && !cur_ctx->is_peer) ? cur_draw : nullptr;
    if (cur_ctx) {
        h_eglBindAPI(cur_ctx->api);
        h_eglMakeCurrent(cur_ctx->edpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    }
    glsurf *late_swap = nullptr;
    EGLSurface late_surf = EGL_NO_SURFACE;
    HWND late_hw = nullptr;
    tt::UnwindUndo late_undo(nullptr, glsurf_swap_undo, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    if (cur_ctx) cur_ctx->owner = 0;
    glsurf *od = cur_draw, *or_ = cur_read;
    cur_ctx = nullptr; cur_dc = cur_rdc = nullptr; cur_draw = cur_read = nullptr;
    gl_claim_late_swap_locked(was_bound, &late_swap, &late_surf, &late_hw, &late_undo);
    glsurf_unref_locked(od);
    glsurf_unref_locked(or_);
    pthread_mutex_unlock(&gl_lock);
    gl_finish_late_swap(late_swap, late_surf, late_hw, &late_undo);
}
/* What fails after the DCs were found good (a bad context, a pixel format that is not the context's) leaves no
 * context current; a bad DC, one without a format or of a destroyed window keeps the old one (recorded, sweep112 wgl.*) */
[[gnu::noinline]] static WINAPI bool make_current(HDC draw_dc, HDC read_dc, void *h)
{
    if (!h) {   /* release */
        if (!cur_ctx && !draw_dc && !read_dc) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return false;
        }
        drop_current();
        return true;
    }
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
    /* Resolve DC validity, HWNDs, and memDC pixel formats before acquiring gl_lock (lock order). */
    bool d_valid = valid_dc(draw_dc), r_valid = (read_dc == draw_dc) ? d_valid : valid_dc(read_dc);
    if (!d_valid || !r_valid) {
        bool gone = !d_valid && draw_dc && draw_dc == cur_dc && cur_draw && __atomic_load_n(&cur_draw->dead, __ATOMIC_ACQUIRE);
        if (!d_valid && draw_dc && !gone) {
            pthread_mutex_lock(&gl_lock);
            gone = gone_dcs.count(draw_dc) != 0;
            pthread_mutex_unlock(&gl_lock);
        }
        tt_set_last_error(gone ? (DWORD)ERROR_TRANSFORM_NOT_SUPPORTED_ : ERROR_INVALID_HANDLE);
        return false;
    }
    HWND dw = tt_gdi_dc_window(draw_dc), rw = (read_dc == draw_dc) ? dw : tt_gdi_dc_window(read_dc);
    int d_dc_fmt = 0, r_dc_fmt = 0;
    if (!dw || !rw) {
        pthread_mutex_lock(&dc_fmt_lock);
        if (!dw) { auto it = dc_format.find(draw_dc); d_dc_fmt = it != dc_format.end() ? it->second : 0; }
        if (rw == dw && read_dc == draw_dc) r_dc_fmt = d_dc_fmt;
        else if (!rw) { auto it = dc_format.find(read_dc); r_dc_fmt = it != dc_format.end() ? it->second : 0; }
        pthread_mutex_unlock(&dc_fmt_lock);
    }
    pid_t me = tt_tid_fast();
    pthread_mutex_lock(&gl_lock);
    int dfmt = 0, rfmt = 0;
    if (dw) { auto it = win_format.find(dw); dfmt = it != win_format.end() ? it->second : 0; }
    else    { dfmt = d_dc_fmt; }
    if (rw == dw && read_dc == draw_dc) rfmt = dfmt;
    else if (rw) { auto it = win_format.find(rw); rfmt = it != win_format.end() ? it->second : 0; }
    else         { rfmt = r_dc_fmt; }
    auto cit = contexts.find(h);
    if (cit == contexts.end()) {
        pthread_mutex_unlock(&gl_lock);
        if (dfmt && rfmt) drop_current();
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return false;
    }
    glctx *c = cit->second;
    if (c->owner && c->owner != me) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_BUSY_);
        return false;
    }
    if (!dfmt || !rfmt) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT);
        return false;
    }
    bool other = c->fmt && !fmts_compatible(c->fmt, dfmt);
    if (other || !fmts_compatible(dfmt, rfmt) || (c->is_bitmap != (dw == nullptr))) {
        pthread_mutex_unlock(&gl_lock);
        if (other) drop_current();
        tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT);
        return false;
    }
    glsurf *ds = nullptr, *rs = nullptr;
    EGLSurface dsurf = EGL_NO_SURFACE, rsurf = EGL_NO_SURFACE;
    EGLDisplay old_mig_edpy = EGL_NO_DISPLAY;
    EGLContext old_mig_ctx = EGL_NO_CONTEXT;
    if (c->is_bitmap) {
        if (c->bmp_surf == EGL_NO_SURFACE) {
            const pixfmt &pf = fmts[dfmt - 1];
            EGLConfig bcfg = (c->edpy == pbuf_dpy && pf.sl_cfg) ? pf.sl_cfg : (pf.pbuf_cfg ? pf.pbuf_cfg : pf.cfg);
            c->bmp_surf = make_pbuffer_on(c->edpy, bcfg, c->bmp_w > 0 ? c->bmp_w : 1, c->bmp_h > 0 ? c->bmp_h : 1);
        }
        if (c->bmp_surf == EGL_NO_SURFACE) {
            pthread_mutex_unlock(&gl_lock);
            tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT);
            return false;
        }
        dsurf = rsurf = c->bmp_surf;
    } else {
        bool can_migrate = !c->is_peer && !c->used && !c->is_shared &&
            (!c->group || (c->group.use_count() == 1 && !__atomic_load_n(&c->group->has_objects, __ATOMIC_ACQUIRE)));
        EGLDisplay want_edpy = (c->is_peer || can_migrate) ? EGL_NO_DISPLAY : c->edpy;
        DWORD err = ERROR_INVALID_HANDLE;
        ds = surface_for(dw, &err, want_edpy);
        rs = (rw == dw) ? ds : surface_for(rw, &err, want_edpy);
        if (!ds || !rs) {
            pthread_mutex_unlock(&gl_lock);
            tt_set_last_error(err);
            return false;
        }
        track_size(ds);
        if (rs != ds) track_size(rs);
        if (c->is_peer) {
            int pw = ds->w > 0 ? ds->w : 1, ph = ds->h > 0 ? ds->h : 1;
            if (c->peer_surf == EGL_NO_SURFACE || c->peer_w != pw || c->peer_h != ph) {
                const pixfmt &pf = fmts[dfmt - 1];
                EGLConfig scfg = (c->edpy == pbuf_dpy && pf.sl_cfg) ? pf.sl_cfg : (pf.pbuf_cfg ? pf.pbuf_cfg : pf.cfg);
                EGLSurface nps = make_pbuffer_on(c->edpy, scfg, pw, ph);
                if (nps != EGL_NO_SURFACE) {
                    if (c->peer_surf != EGL_NO_SURFACE) h_eglDestroySurface(c->edpy, c->peer_surf);
                    c->peer_surf = nps; c->peer_w = pw; c->peer_h = ph;
                }
            }
            if (c->peer_surf == EGL_NO_SURFACE) {
                pthread_mutex_unlock(&gl_lock);
                tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT);
                return false;
            }
            glsurf_ref_locked(ds);
            glsurf_ref_locked(rs);
            dsurf = rsurf = c->peer_surf;
        } else {
            if (ds->edpy != rs->edpy) {
                pthread_mutex_unlock(&gl_lock);
                tt_set_last_error(ERROR_INVALID_OPERATION_);
                return false;
            }
            if (ds->edpy != c->edpy) {
                if (!can_migrate) {
                    pthread_mutex_unlock(&gl_lock);
                    tt_set_last_error(ERROR_INVALID_OPERATION_);
                    return false;
                }
                const pixfmt &pf = fmts[dfmt - 1];
                bool no_cfg = (ds->edpy == pbuf_dpy) ? pbuf_has_no_config : has_no_config;
                EGLConfig ccfg = no_cfg ? EGL_NO_CONFIG_KHR : (ds->edpy == pbuf_dpy && pf.sl_cfg ? pf.sl_cfg : pf.cfg);
                EGLenum prev_api_m = h_eglQueryAPI ? h_eglQueryAPI() : c->api;
                if (prev_api_m != c->api) h_eglBindAPI(c->api);
                EGLContext nc = h_eglCreateContext(ds->edpy, ccfg, EGL_NO_CONTEXT, c->attrs.data());
                if (prev_api_m != c->api && prev_api_m != EGL_NONE) h_eglBindAPI(prev_api_m);
                if (nc == EGL_NO_CONTEXT) {
                    pthread_mutex_unlock(&gl_lock);
                    tt_set_last_error(ERROR_INVALID_OPERATION_);
                    return false;
                }
                old_mig_edpy = c->edpy;
                old_mig_ctx = c->ctx;
                c->edpy = ds->edpy;
                c->ctx = nc;
            }
            glsurf_ref_locked(ds);
            glsurf_ref_locked(rs);
            dsurf = egl_surf(ds);
            rsurf = egl_surf(rs);
        }
    }
    /* Pin surfaces and reserve context ownership under gl_lock, then run eglMakeCurrent outside gl_lock. */
    pid_t prev_owner = c->owner;
    c->owner = me;
    EGLenum api = c->api;
    EGLDisplay edpy = c->edpy;
    EGLContext ectx = c->ctx;
    EGLDisplay prev_edpy = cur_ctx ? cur_ctx->edpy : EGL_NO_DISPLAY;
    EGLenum prev_api = cur_ctx ? cur_ctx->api : EGL_NONE;
    EGLContext prev_ectx = cur_ctx ? cur_ctx->ctx : EGL_NO_CONTEXT;
    EGLSurface prev_ds = ctx_cur_surf(cur_ctx, cur_draw);
    EGLSurface prev_rs = ctx_cur_surf(cur_ctx, cur_read);
    pthread_mutex_unlock(&gl_lock);
    if (old_mig_ctx != EGL_NO_CONTEXT) h_eglDestroyContext(old_mig_edpy, old_mig_ctx);

    if (cur_ctx && !cur_ctx->is_peer && cur_draw && cur_draw != ds) gl_drain_cross_swap_if_pending();
    bool was_same_rebind = false;
    bool unbound_prev = (prev_edpy != EGL_NO_DISPLAY && (prev_edpy != edpy || prev_api != api));
    if (unbound_prev) {
        if (cur_ctx && cur_ctx->is_peer) gl_flush_peer_to_surf();
        h_eglBindAPI(prev_api);
        h_eglMakeCurrent(prev_edpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    } else if (cur_ctx && cur_ctx != c && cur_ctx->is_peer) {
        gl_flush_peer_to_surf();
    } else if (cur_ctx && cur_ctx == c && cur_draw && cur_draw == ds && !c->is_peer && !c->is_bitmap) {
        /* Same-context rebind on the window: snapshot backbuffer only when needed for peer-thread contexts. */
        was_same_rebind = true;
        gl_snapshot_surf_for_peer(true);
    }
    h_eglBindAPI(api);
    bool ok = h_eglMakeCurrent(edpy, dsurf, rsurf, ectx) != 0;
    EGLint e = ok ? 0 : h_eglGetError();
    bool became_peer = false;
    if (!ok && e == 0x3002 /* EGL_BAD_ACCESS */ && !c->is_bitmap && !c->is_peer && ds && !c->used && !c->is_shared &&
        (!c->group || c->group.use_count() == 1) && pbuf_dpy != EGL_NO_DISPLAY) {
        /* Another thread currently has ds->surf bound in EGL (EGL 1.5 forbids concurrent bind of one
         * EGLSurface). Recreate this unused context on a peer surfaceless pbuffer and write back on unbind. */
        pthread_mutex_lock(&gl_lock);
        const pixfmt &pf = fmts[dfmt - 1];
        EGLConfig scfg = pf.sl_cfg ? pf.sl_cfg : (pf.pbuf_cfg ? pf.pbuf_cfg : pf.cfg);
        int pw = ds->w > 0 ? ds->w : 1, ph = ds->h > 0 ? ds->h : 1;
        EGLSurface ps = make_pbuffer_on(pbuf_dpy, scfg, pw, ph);
        EGLConfig ccfg = pbuf_has_no_config ? EGL_NO_CONFIG_KHR : scfg;
        EGLContext pc = (ps != EGL_NO_SURFACE) ? h_eglCreateContext(pbuf_dpy, ccfg, EGL_NO_CONTEXT, c->attrs.data()) : EGL_NO_CONTEXT;
        if (pc != EGL_NO_CONTEXT) {
            EGLDisplay old_edpy = c->edpy;
            EGLContext old_ctx = c->ctx;
            c->edpy = pbuf_dpy;
            c->ctx = pc;
            c->is_peer = true;
            __atomic_add_fetch(&peer_ctx_count, 1u, __ATOMIC_RELEASE);
            c->peer_surf = ps;
            c->peer_w = pw; c->peer_h = ph;
            edpy = pbuf_dpy; ectx = pc; dsurf = rsurf = ps;
            pthread_mutex_unlock(&gl_lock);
            destroy_ectx(c->group.get(), old_edpy, old_ctx);
            if (!unbound_prev && prev_edpy != EGL_NO_DISPLAY && prev_edpy != edpy) {
                h_eglBindAPI(prev_api);
                h_eglMakeCurrent(prev_edpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
                unbound_prev = true;
            }
            h_eglBindAPI(api);
            ok = h_eglMakeCurrent(edpy, dsurf, rsurf, ectx) != 0;
            if (ok) became_peer = true;
            else e = h_eglGetError();
        } else {
            if (ps != EGL_NO_SURFACE) h_eglDestroySurface(pbuf_dpy, ps);
            pthread_mutex_unlock(&gl_lock);
        }
    }
    if (!ok && unbound_prev && prev_ectx != EGL_NO_CONTEXT) {
        h_eglBindAPI(prev_api);
        h_eglMakeCurrent(prev_edpy, prev_ds, prev_rs, prev_ectx);
    }

    tt::UnwindUndo late_undo(nullptr, glsurf_swap_undo, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    if (ok) {
        glsurf *od = cur_draw, *or_ = cur_read;
        glsurf *late_swap = nullptr;
        EGLSurface late_surf = EGL_NO_SURFACE;
        HWND late_hw = nullptr;
        if (cur_ctx && !cur_ctx->is_peer && od && od != ds)
            gl_claim_late_swap_locked(od, &late_swap, &late_surf, &late_hw, &late_undo);
        if (!c->is_peer && !c->is_bitmap && ds) __atomic_store_n(&ds->bound_tid, me, __ATOMIC_RELEASE);
        if (cur_ctx && cur_ctx != c) cur_ctx->owner = 0;
        c->used = true;
        bool apply_st = c->has_pending_state;
        gl_state_snap st = c->pending_state;
        c->has_pending_state = false;
        bool no_compat = c->is_core || c->api == EGL_OPENGL_ES_API;
        bool is_es = (c->api == EGL_OPENGL_ES_API);
        bool multi_ctx = contexts.size() > 1;
        cur_ctx = c; cur_dc = draw_dc; cur_rdc = read_dc; cur_draw = ds; cur_read = rs;
        glsurf_unref_locked(od);
        glsurf_unref_locked(or_);
        pthread_mutex_unlock(&gl_lock);
        gl_finish_late_swap(late_swap, late_surf, late_hw, &late_undo);
        if (apply_st) apply_gl_state(st, no_compat, is_es);
        gl_detect_swrast_once();
        if (became_peer) gl_load_peer_from_surf();
        else { gl_sync_peer_if_needed(); gl_save_skipped(!was_same_rebind && multi_ctx); }
        return true;
    }
    if (cur_ctx != c) c->owner = prev_owner;
    glsurf_unref_locked(ds);
    glsurf_unref_locked(rs);
    pthread_mutex_unlock(&gl_lock);
    static unsigned nlog;
    if (__builtin_expect(tt_debug, 0)) gl_log_capped(&nlog, "eglMakeCurrent(ctx=%p, draw=%p, read=%p) failed: %#x", h, dw, rw, e);
    tt_set_last_error(ERROR_INVALID_OPERATION_);
    return false;
}

static int (*gl_shown_state_hook)(struct tt_wl_window *) = nullptr;
static bool (*gl_can_vsync_hook)(struct tt_wl_window *) = nullptr;
static inline int gl_wl_shown_state(struct tt_wl_window *ww)
{
    return __builtin_expect(gl_shown_state_hook != nullptr, 0) ? gl_shown_state_hook(ww) : tt_wl_shown_state(ww);
}
static inline bool gl_wl_can_egl_vsync(struct tt_wl_window *ww)
{
    if (__builtin_expect(gl_can_vsync_hook != nullptr, 0)) return gl_can_vsync_hook(ww);
    if (__builtin_expect(gl_shown_state_hook != nullptr, 0)) return false;
    return tt_wl_can_egl_vsync(ww);
}

static void wait_frame_seq(glsurf *s, struct tt_wl_window *ww, uint32_t prev_seq)
{
    /* at most ~100 ms: an invisible or minimised window gets no frame callbacks, its next swaps go by the vblanks */
    bool have_end = false;
    struct timespec end = {};
    while (__atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE) == prev_seq) {
        if (__atomic_load_n(&s->dead, __ATOMIC_ACQUIRE) || gl_wl_shown_state(ww) != 2) return;
        long ns;
        if (!have_end) {
            clock_gettime(CLOCK_MONOTONIC, &end);
            end.tv_nsec += 100000000L;
            if (end.tv_nsec >= 1000000000L) { end.tv_sec++; end.tv_nsec -= 1000000000L; }
            have_end = true;
            ns = 100000000L;
        } else {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            int64_t diff = (int64_t)(end.tv_sec - now.tv_sec) * 1000000000LL + (end.tv_nsec - now.tv_nsec);
            if (diff <= 0) { __atomic_store_n(&s->no_frames, true, __ATOMIC_RELAXED); return; }
            ns = (long)diff;
        }
        struct timespec rel = { ns / 1000000000L, ns % 1000000000L };
        tt_present_wait_syscall(SYS_futex, &s->frame_seq, FUTEX_WAIT_PRIVATE, prev_seq, &rel, NULL, 0);
    }
}

/* wglSwapIntervalEXT(n), n >= 2 or <= -2: until the n-th vblank after the last swap. Counted on the monitor's own grid:
 * the compositor sends no frame callbacks while nothing of the surface is visible (bug: 100 ms for each frame).
 * On the surface's futex, so that DestroyWindow ends it */
static void wait_vblanks(glsurf *s, int mon, uint64_t due, int pace)
{
    for (;;) {
        uint32_t seq = __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE);
        if (__atomic_load_n(&s->dead, __ATOMIC_ACQUIRE)) return;
        tt_vblank_info v;
        tt_vblank_query(mon, tt_vblank_now(), &v);
        if (v.count >= due || due - v.count > (uint64_t)pace) return;   /* (more: another monitor has this number now) */
        int64_t at = v.last_ns + (int64_t)(due - v.count) * v.period_ns;
        struct timespec abs = { (time_t)(at / 1000000000LL), (long)(at % 1000000000LL) };
        tt_present_wait_syscall(SYS_futex, &s->frame_seq, FUTEX_WAIT_BITSET_PRIVATE, seq, &abs, NULL, FUTEX_BITSET_MATCH_ANY);
    }
}
/* gl_lock held, right before a swap with an interval: what the next one waits for */
static void arm_pacing_locked(glsurf *s, int pace)
{
    /* no_frames: no second callback is asked for while the first is out (a hidden window would collect them for hours) */
    if (__builtin_expect(s->no_frames, 0)) s->no_frames = __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE) == s->frame_wait_seq;
    if (pace >= 2 || s->no_frames) {
        int mon = tt_wl_window_monitor(s->ww);
        tt_vblank_info v;
        s->swap_mon = mon < 0 ? 0 : mon;
        tt_vblank_query(s->swap_mon, tt_vblank_now(), &v);
        s->swap_count = v.count;
    } else {
        uint32_t fseq = __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE);
        bool armed = s->wl_child ? tt_wl_child_frame(s->wl_child, &s->frame_seq) : tt_wl_content_frame(s->ww, &s->frame_seq, s->wls);
        s->frame_wait_seq = fseq;
        s->frame_pending = armed;
    }
}

/* Windows SwapBuffers(HDC) does not require a current GL context (e.g. CEF3 ScopedGLContext calling
 * wglMakeCurrent(NULL, NULL) before SwapBuffers) nor cur_draw == s, whereas Mesa eglSwapBuffers fails
 * with EGL_BAD_SURFACE (0x300d) unless surf == ctx->DrawSurface on the calling thread.
 * Fast path: cur_ctx && cur_draw == s calls h_eglSwapBuffers directly (zero overhead).
 * Slow path: temporarily bind a lazy per-surface helper context, swap, and restore the thread's
 * previous EGL binding without touching WGL TLS state. Lock order: swap_bind_lock -> gl_lock. */
static void *gl_gamma_proc(const char *name) { return (void *)h_eglGetProcAddress(name); }
static BOOL egl_swap_surface(glsurf *s, EGLSurface surf, HWND hw, int want_iv)
{
    if (cur_ctx && cur_ctx->is_peer && cur_draw == s) gl_flush_peer_to_surf();
    const bool gamma_on = __builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0) != 0;
    if (!gamma_on && cur_ctx && !cur_ctx->is_peer && cur_ctx->edpy == dpy && cur_draw == s) {
        if (s->wayland) apply_egl_interval(s, dpy, want_iv);
        __atomic_store_n(&s->cross_swap_pending, 0, __ATOMIC_RELEASE);
        BOOL ok = h_eglSwapBuffers(dpy, surf);
        if (!ok && __builtin_expect(tt_debug, 0)) {
            static unsigned nerr;
            gl_log_capped(&nerr, "eglSwapBuffers(%p) failed: %#x", hw, h_eglGetError());
        }
        return ok;
    }
    if (gamma_on && cur_ctx && !cur_ctx->is_peer && cur_ctx->edpy == dpy && cur_draw == s) {
        if (auto fl = __atomic_load_n(&real_glFlush, __ATOMIC_ACQUIRE)) { tt::NoSuspend ns; fl(); }
    }
    BOOL ok = FALSE;
    bool attempted_swap = false;
    {
        tt::UnwindLock<tt::CallMutex> sbl(s->swap_bind_lock);
        pthread_mutex_lock(&gl_lock);
        if (s->swap_ctx == EGL_NO_CONTEXT && !s->dead) {
            EGLenum prev_api = h_eglQueryAPI ? h_eglQueryAPI() : (cur_ctx ? cur_ctx->api : EGL_OPENGL_API);
            if (prev_api != EGL_OPENGL_API) h_eglBindAPI(EGL_OPENGL_API);
            EGLConfig cfg = (s->fmt > 0 && (size_t)s->fmt <= fmts.size())
                ? fmts[s->fmt - 1].cfg
                : (has_no_config ? EGL_NO_CONFIG_KHR : fmts[0].cfg);
            EGLint a[] = { EGL_NONE };
            s->swap_ctx = h_eglCreateContext(dpy, cfg, EGL_NO_CONTEXT, a);
            if (prev_api != EGL_OPENGL_API && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
        }
        EGLContext sctx = s->dead ? EGL_NO_CONTEXT : s->swap_ctx;
        bool is_wl = s->wayland;
        EGLDisplay pedpy = cur_ctx ? cur_ctx->edpy : EGL_NO_DISPLAY;
        EGLSurface pds = ctx_cur_surf(cur_ctx, cur_draw);
        EGLSurface prs = ctx_cur_surf(cur_ctx, cur_read);
        EGLContext pctx = cur_ctx ? cur_ctx->ctx : EGL_NO_CONTEXT;
        EGLenum papi = cur_ctx ? cur_ctx->api : EGL_NONE;
        pthread_mutex_unlock(&gl_lock);

        if (sctx != EGL_NO_CONTEXT) {
            EGLenum prev_api = h_eglQueryAPI ? h_eglQueryAPI() : (cur_ctx ? cur_ctx->api : EGL_OPENGL_API);
            const bool switch_unbind = pedpy != EGL_NO_DISPLAY && (pedpy != dpy || papi != EGL_OPENGL_API);
            if (switch_unbind) {
                h_eglBindAPI(papi);
                h_eglMakeCurrent(pedpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
            }
            if (switch_unbind || prev_api != EGL_OPENGL_API) h_eglBindAPI(EGL_OPENGL_API);
            auto do_temp_swap = [&]() -> bool {
                temp_swap_bound = true;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (!h_eglMakeCurrent(dpy, surf, surf, sctx)) {
                    temp_swap_bound = false;
                    return false;
                }
                if (is_wl) apply_egl_interval(s, dpy, want_iv);
                if (__builtin_expect(__atomic_load_n(&tt_gamma_on, __ATOMIC_ACQUIRE), 0)) {
                    EGLint sw = 0, sh = 0;
                    if (h_eglQuerySurface && h_eglQuerySurface(dpy, surf, EGL_WIDTH, &sw) && h_eglQuerySurface(dpy, surf, EGL_HEIGHT, &sh)) {
                        tt::NoSuspend ns;
                        tt_gl_gamma_draw(&s->gamma, gl_gamma_proc, sw, sh);
                    }
                }
                __atomic_store_n(&s->cross_swap_pending, 0, __ATOMIC_RELEASE);
                attempted_swap = true;
                ok = h_eglSwapBuffers(dpy, surf);
                if (!ok && __builtin_expect(tt_debug, 0)) {
                    static unsigned nerr;
                    gl_log_capped(&nerr, "eglSwapBuffers(%p, unbound) failed: %#x", hw, h_eglGetError());
                }
                if (pedpy != EGL_NO_DISPLAY) {
                    if (switch_unbind) {
                        h_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
                        __atomic_signal_fence(__ATOMIC_SEQ_CST);
                        temp_swap_bound = false;
                    }
                    h_eglBindAPI(papi);
                    h_eglMakeCurrent(pedpy, pds, prs, pctx);
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    temp_swap_bound = false;
                } else {
                    h_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
                    __atomic_signal_fence(__ATOMIC_SEQ_CST);
                    temp_swap_bound = false;
                    if (prev_api != EGL_OPENGL_API && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
                }
                return true;
            };
            if (!do_temp_swap()) {
                EGLint err = h_eglGetError();
                if (err == 0x3002 /* EGL_BAD_ACCESS */) {
                    /* Another thread holds surf current in EGL. Full-barrier Dekker pair with gl_claim_late_swap_locked():
                     * increment pending before reading bound_tid; if the owner already unbound, claim single-consumer token
                     * via xchg before retrying so neither double-swap nor lost swap can occur. */
                    __atomic_add_fetch(&s->cross_swap_pending, 1u, __ATOMIC_SEQ_CST);
                    bool retried_ok = false;
                    if (__atomic_load_n(&s->bound_tid, __ATOMIC_SEQ_CST) == 0 &&
                        __atomic_exchange_n(&s->cross_swap_pending, 0u, __ATOMIC_SEQ_CST) != 0u) {
                        if (do_temp_swap()) {
                            retried_ok = true;
                        } else if (h_eglGetError() == 0x3002 /* EGL_BAD_ACCESS */) {
                            /* A third thread bound surf in the meantime; hand the token back to it. */
                            __atomic_add_fetch(&s->cross_swap_pending, 1u, __ATOMIC_SEQ_CST);
                        }
                    }
                    if (!retried_ok) {
                        if (switch_unbind) {
                            h_eglBindAPI(papi);
                            h_eglMakeCurrent(pedpy, pds, prs, pctx);
                        } else if (prev_api != EGL_OPENGL_API && prev_api != EGL_NONE) {
                            h_eglBindAPI(prev_api);
                        }
                        ok = TRUE;
                    }
                } else {
                    if (switch_unbind) {
                        h_eglBindAPI(papi);
                        h_eglMakeCurrent(pedpy, pds, prs, pctx);
                    } else if (prev_api != EGL_OPENGL_API && prev_api != EGL_NONE) {
                        h_eglBindAPI(prev_api);
                    }
                    if (__builtin_expect(tt_debug, 0)) {
                        static unsigned nerr;
                        gl_log_capped(&nerr, "eglSwapBuffers(%p) temp eglMakeCurrent failed: %#x", hw, err);
                    }
                }
            }
        }
    }
    if (!ok && !attempted_swap && cur_ctx && !cur_ctx->is_peer && cur_ctx->edpy == dpy && cur_draw == s)
        return h_eglSwapBuffers(dpy, surf);
    return ok;
}

[[gnu::noinline]] static WINAPI BOOL swap_buffers(HDC dc)
{
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return FALSE; }
    HWND hw = tt_gdi_dc_window(dc);
    tt::UnwindUndo ref_undo(nullptr, glsurf_ref_undo, /*at_end=*/true);
    tt::UnwindUndo swap_undo(nullptr, glsurf_in_swap_undo, /*at_end=*/true);
    tt::UnwindUndo px_undo(nullptr, gl_rgba_free_undo, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    auto it = surfaces.find(hw);
    glsurf *s = (it != surfaces.end() && !it->second->dead && it->second->surf != EGL_NO_SURFACE) ? it->second : nullptr;
    if (!s && hw && it == surfaces.end() && win_format.find(hw) != win_format.end()) {
        DWORD serr = 0;
        s = surface_for(hw, &serr);
    }
    if (!s) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    glsurf_ref_locked(s);
    ref_undo.held(s);
    bool wayland = s->wayland;
    struct tt_wl_window *ww = s->ww;
    EGLSurface surf = s->surf;
    int interval = s->interval;
    if (!wayland || !ww) {
        pthread_mutex_unlock(&gl_lock);
        if (p_glFlush && cur_ctx) p_glFlush();
        gl_exchange_front_back(s);
        pthread_mutex_lock(&gl_lock);
        bool rebind = false;
        glsurf *od = nullptr, *or_ = nullptr;
        if (!s->dead && glsurf_detached_reattachable_locked(s, hw)) {
            DWORD serr = 0;
            int saved_interval = s->interval;
            EGLDisplay want_edpy = (cur_draw == s && cur_ctx && !cur_ctx->is_peer) ? cur_ctx->edpy : EGL_NO_DISPLAY;
            glsurf *ns = surface_for(hw, &serr, want_edpy);
            if (ns && ns != s) {
                ns->interval = saved_interval;
                if (cur_draw == s && cur_ctx && !cur_ctx->is_peer && !cur_ctx->is_bitmap && cur_ctx->edpy == ns->edpy) {
                    od = cur_draw;
                    cur_draw = ns;
                    glsurf_ref_locked(cur_draw);
                    if (cur_read == s) {
                        or_ = cur_read;
                        cur_read = ns;
                        glsurf_ref_locked(cur_read);
                    }
                    __atomic_store_n(&ns->bound_tid, (pid_t)syscall(SYS_gettid), __ATOMIC_RELEASE);
                    rebind = true;
                }
            }
        } else if (!s->dead && track_size(s) && cur_draw == s && cur_ctx && !cur_ctx->is_peer) {
            rebind = true;
        }
        EGLDisplay redpy = rebind ? cur_ctx->edpy : EGL_NO_DISPLAY;
        EGLenum api = rebind ? cur_ctx->api : 0;
        EGLContext ectx = rebind ? cur_ctx->ctx : EGL_NO_CONTEXT;
        EGLSurface dsurf = rebind ? egl_surf(cur_draw) : EGL_NO_SURFACE;
        EGLSurface rsurf = rebind ? egl_surf(cur_read) : EGL_NO_SURFACE;
        glsurf *cd = rebind ? cur_draw : nullptr, *cr = rebind ? cur_read : nullptr;
        if (rebind) { glsurf_ref_locked(cd); glsurf_ref_locked(cr); }
        glsurf_unref_locked(s);
        ref_undo.end();
        pthread_mutex_unlock(&gl_lock);
        if (rebind) {
            h_eglBindAPI(api);
            h_eglMakeCurrent(redpy, dsurf, rsurf, ectx);
            pthread_mutex_lock(&gl_lock);
            glsurf_unref_locked(cd);
            glsurf_unref_locked(cr);
            glsurf_unref_locked(od);
            glsurf_unref_locked(or_);
            pthread_mutex_unlock(&gl_lock);
        }
        return TRUE;
    }
    /* Hidden / unmapped window: skip frame waits and avoid committing to an unmapped wl_subsurface
     * (which burns 100 ms per swap and risks blocking in Mesa get_back_bo() if the compositor
     * withholds wl_buffer.release on unmapped subsurfaces, e.g. BDO hidden CEF window).
     * When shown but not yet configured (state == 1), allow at most one unpaced initial swap so
     * single-frame apps don't lose their first frame while continuous loops still never stall. */
    int shown_st;
    if (s->wl_child) {
        bool child_vis = sync_child_locked(s);
        ww = s->ww;
        shown_st = child_vis ? gl_wl_shown_state(ww) : 0;
    } else {
        shown_st = gl_wl_shown_state(ww);   /* lock order: gl_lock -> tt_wl_lock */
    }
    if (shown_st == 0) {
        s->frame_pending = s->no_frames = false;
        s->preconfig_swapped = false;
        track_size(s);
        pthread_mutex_unlock(&gl_lock);
        if (p_glFlush && cur_ctx) p_glFlush();
        gl_exchange_front_back(s);
        pthread_mutex_lock(&gl_lock);
        glsurf_unref_locked(s);
        ref_undo.end();
        pthread_mutex_unlock(&gl_lock);
        static unsigned nskip;
        if (__builtin_expect(tt_debug, 0)) gl_log_capped(&nskip, "SwapBuffers(%p): skipping hidden window", hw);
        return TRUE;
    }
    if (shown_st == 1) {
        s->frame_pending = s->no_frames = false;
        if (!s->preconfig_swapped) {
            s->preconfig_swapped = true;
            sync_gl_tearing_locked(s, ww, interval == 0);
            s->in_swap++;
            swap_undo.held(s);
            int ew = s->w, eh = s->h;
            bool is_dbl = s->fmt > 0 && (size_t)s->fmt <= fmts.size() && fmts[s->fmt - 1].dbl;
            pthread_mutex_unlock(&gl_lock);
            BOOL ok;
            {
                gl_rgba_buf back_px;
                bool sw_exch = gl_sw_exch_begin(s, ew, eh, is_dbl, &back_px);
                if (back_px.p) px_undo.held(back_px.p);
                ok = egl_swap_surface(s, surf, hw, 0);
                if (ok) tt_milestone(TT_MS_FRAME_GL, "frame (OpenGL)");
                if (ok && sw_exch) gl_sw_exch_finish(s, ew, eh, &back_px, &px_undo);
                else px_undo.end();
            }
            pthread_mutex_lock(&gl_lock);
            if (ok) mark_gl_presented_locked(s);
            finish_swap_locked(s);
            swap_undo.end();
            track_size(s);
            glsurf_unref_locked(s);
            ref_undo.end();
            pthread_mutex_unlock(&gl_lock);
            if (!ok) tt_set_last_error(ERROR_INVALID_HANDLE);
            return ok;
        }
        track_size(s);
        pthread_mutex_unlock(&gl_lock);
        if (p_glFlush && cur_ctx) p_glFlush();
        gl_exchange_front_back(s);
        pthread_mutex_lock(&gl_lock);
        glsurf_unref_locked(s);
        ref_undo.end();
        pthread_mutex_unlock(&gl_lock);
        return TRUE;
    }
    s->preconfig_swapped = false;
    bool do_wait = s->frame_pending;
    uint32_t wait_seq = s->frame_wait_seq;
    s->frame_pending = false;
    int pace = interval < 0 ? -std::max(interval, -60) : std::min(interval, 60);
    bool use_egl_vsync = (interval == 1 && !s->no_frames &&
                          __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE) > 0 &&
                          __atomic_load_n(&gl_swrast_state, __ATOMIC_ACQUIRE) == 0 &&
                          gl_wl_can_egl_vsync(ww));
    bool vblanks = (pace >= 2 || (pace && s->no_frames)) && s->swap_mon >= 0;
    bool need_wait = vblanks || (do_wait && __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE) == wait_seq);
    int want_egl_iv = use_egl_vsync ? 1 : 0;
    int ew = 0, eh = 0;
    bool is_dbl = false;
    if (!need_wait) {
        /* Fast path (interval == 0, first frame, native wp_fifo_v1 VSync, or interval == +/-1 whose
         * vblank already fired): arm next frame callback only when not using Mesa wp_fifo_v1 VSync. */
        bool want_async = (interval == 0) || (interval == -1 && do_wait);
        sync_gl_tearing_locked(s, ww, want_async);
        if (pace && !use_egl_vsync) arm_pacing_locked(s, pace);
        s->in_swap++;
        swap_undo.held(s);
        ew = s->w; eh = s->h;
        is_dbl = s->fmt > 0 && (size_t)s->fmt <= fmts.size() && fmts[s->fmt - 1].dbl;
        pthread_mutex_unlock(&gl_lock);
    } else {
        int mon = s->swap_mon;
        uint64_t due = s->swap_count + (uint64_t)pace;
        pthread_mutex_unlock(&gl_lock);
        if (vblanks) wait_vblanks(s, mon, due, pace);
        else wait_frame_seq(s, ww, wait_seq);
        pthread_mutex_lock(&gl_lock);
        if (s->dead) {
            glsurf_unref_locked(s);
            ref_undo.end();
            pthread_mutex_unlock(&gl_lock);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (!s->ww) {
            track_size(s);
            pthread_mutex_unlock(&gl_lock);
            if (p_glFlush && cur_ctx) p_glFlush();
            gl_exchange_front_back(s);
            pthread_mutex_lock(&gl_lock);
            glsurf_unref_locked(s);
            ref_undo.end();
            pthread_mutex_unlock(&gl_lock);
            return TRUE;
        }
        int post_st;
        if (s->wl_child) {
            bool vis = sync_child_locked(s);
            ww = s->ww;
            post_st = vis ? gl_wl_shown_state(ww) : 0;
        } else {
            ww = s->ww;
            post_st = gl_wl_shown_state(ww);   /* lock order: gl_lock -> tt_wl_lock */
        }
        if (post_st == 0) {
            s->frame_pending = s->no_frames = false;
            s->preconfig_swapped = false;
            track_size(s);
            pthread_mutex_unlock(&gl_lock);
            if (p_glFlush && cur_ctx) p_glFlush();
            gl_exchange_front_back(s);
            pthread_mutex_lock(&gl_lock);
            glsurf_unref_locked(s);
            ref_undo.end();
            pthread_mutex_unlock(&gl_lock);
            return TRUE;
        }
        use_egl_vsync = (post_st == 2 && interval == 1 && !s->no_frames &&
                         __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE) > 0 &&
                         __atomic_load_n(&gl_swrast_state, __ATOMIC_ACQUIRE) == 0 &&
                         gl_wl_can_egl_vsync(ww));
        want_egl_iv = use_egl_vsync ? 1 : 0;
        sync_gl_tearing_locked(s, ww, interval == 0);
        if (pace && post_st == 2 && !use_egl_vsync) arm_pacing_locked(s, pace);
        s->in_swap++;
        swap_undo.held(s);
        ew = s->w; eh = s->h;
        is_dbl = s->fmt > 0 && (size_t)s->fmt <= fmts.size() && fmts[s->fmt - 1].dbl;
        pthread_mutex_unlock(&gl_lock);
    }
    BOOL ok;
    {
        gl_rgba_buf back_px;
        bool sw_exch = gl_sw_exch_begin(s, ew, eh, is_dbl, &back_px);
        if (back_px.p) px_undo.held(back_px.p);
        ok = egl_swap_surface(s, surf, hw, want_egl_iv);
        if (ok) tt_milestone(TT_MS_FRAME_GL, "frame (OpenGL)");
        if (ok && sw_exch) gl_sw_exch_finish(s, ew, eh, &back_px, &px_undo);
        else px_undo.end();
    }
    pthread_mutex_lock(&gl_lock);
    if (ok) mark_gl_presented_locked(s);
    finish_swap_locked(s);
    swap_undo.end();
    track_size(s);   /* the next frame gets the new size */
    glsurf_unref_locked(s);
    ref_undo.end();
    pthread_mutex_unlock(&gl_lock);
    if (!ok) tt_set_last_error(ERROR_INVALID_HANDLE);
    return ok;
}

int tt_gl_h25_postwait_test(HDC dc)
{
    if (!gl_ready()) return -1;
    HWND hw = tt_gdi_dc_window(dc);
    if (!hw) return -2;
    static int calls, swaps;
    calls = 0; swaps = 0;
    auto mock_shown = +[](struct tt_wl_window *) -> int { return ++calls == 1 ? 2 : 0; };
    auto mock_swap = +[](EGLDisplay, EGLSurface) -> EGLBoolean { swaps++; return EGL_TRUE; };
    glsurf *tmp = new (std::nothrow) glsurf();
    if (!tmp) return -3;
    tmp->hwnd = hw;
    tmp->wayland = true;
    tmp->ww = (struct tt_wl_window *)(uintptr_t)0x1;
    tmp->surf = (EGLSurface)(uintptr_t)0x1;
    tmp->edpy = dpy;
    tmp->interval = 1;
    tmp->frame_pending = true;
    tmp->frame_wait_seq = 1;
    tmp->frame_seq = 1;
    glsurf *prev = nullptr;
    auto sv_swap = h_eglSwapBuffers;
    {
        pthread_mutex_lock(&gl_lock);
        auto it = surfaces.find(hw);
        if (it != surfaces.end()) {
            prev = it->second;
            it->second = tmp;
        } else {
            if (!tt::try_hash_insert_probe(surfaces)) {
                pthread_mutex_unlock(&gl_lock);
                delete tmp;
                return 0;
            }
            surfaces.emplace(hw, tmp);
        }
        gl_shown_state_hook = mock_shown;
        h_eglSwapBuffers = mock_swap;
        pthread_mutex_unlock(&gl_lock);
    }
    BOOL ok = swap_buffers(dc);
    int res = (ok && calls == 3 && swaps == 0 && !tmp->frame_pending) ? 1 : 0;
    {
        pthread_mutex_lock(&gl_lock);
        gl_shown_state_hook = nullptr;
        h_eglSwapBuffers = sv_swap;
        if (prev) {
            auto it = surfaces.find(hw);
            if (it != surfaces.end()) it->second = prev;
            else if (tt::try_hash_insert_probe(surfaces)) surfaces.emplace(hw, prev);
        } else surfaces.erase(hw);
        pthread_mutex_unlock(&gl_lock);
    }
    delete tmp;
    return res;
}

/* Test hook (TITANIA_TEST_HOOKS=1): SJ-WSI-02/03 OpenGL swap_buffers interval & presented checks. */
int tt_gl_test_sj_wsi(HDC dc)
{
    if (!dc || !gl_ready()) return -1;
    HWND hw = tt_gdi_dc_window(dc);
    if (!hw) return -2;
    static int s_shown, s_last_iv, s_iv_calls, s_swaps;
    static bool s_can_vsync;
    s_shown = 2; s_last_iv = -99; s_iv_calls = 0; s_swaps = 0; s_can_vsync = true;
    auto mock_shown = +[](struct tt_wl_window *) -> int { return s_shown; };
    auto mock_can = +[](struct tt_wl_window *) -> bool { return s_can_vsync; };
    auto mock_iv = +[](EGLDisplay, EGLint iv) -> EGLBoolean { s_last_iv = iv; s_iv_calls++; return EGL_TRUE; };
    auto mock_swap = +[](EGLDisplay, EGLSurface) -> EGLBoolean { s_swaps++; return EGL_TRUE; };
    glsurf *tmp = new (std::nothrow) glsurf();
    if (!tmp) return -3;
    glctx fake_ctx = {};
    fake_ctx.edpy = dpy;
    fake_ctx.is_peer = false;
    tmp->hwnd = hw;
    tmp->wayland = true;
    tmp->ww = (struct tt_wl_window *)(uintptr_t)0x1;
    tmp->wls = nullptr;   /* fake ww: avoid deref in tt_wl_vulkan_set_presented / tt_wl_content_set_tearing */
    tmp->surf = (EGLSurface)(uintptr_t)0x1;
    tmp->edpy = dpy;
    tmp->interval = 1;
    tmp->frame_seq = 1;   /* compositor confirmed delivering frames */
    glsurf *prev = nullptr;
    glctx *sv_ctx = cur_ctx;
    glsurf *sv_draw = cur_draw;
    auto sv_swap = h_eglSwapBuffers;
    auto sv_iv = h_eglSwapInterval;
    int sv_swrast = __atomic_exchange_n(&gl_swrast_state, 0, __ATOMIC_ACQ_REL);
    {
        pthread_mutex_lock(&gl_lock);
        auto it = surfaces.find(hw);
        if (it != surfaces.end()) prev = it->second;
        surfaces[hw] = tmp;
        gl_shown_state_hook = mock_shown;
        gl_can_vsync_hook = mock_can;
        h_eglSwapBuffers = mock_swap;
        h_eglSwapInterval = mock_iv;
        cur_ctx = &fake_ctx;
        cur_draw = tmp;
        pthread_mutex_unlock(&gl_lock);
    }
    int bits = 0;
    /* bit 0: mapped+hw+fifo+frame_seq>0+interval=1 -> eglSwapInterval(1), no frame_pending */
    BOOL r1 = swap_buffers(dc);
    if (r1 && s_last_iv == 1 && s_iv_calls == 1 && s_swaps == 1 && !tmp->frame_pending) bits |= 0x01;
    /* bit 1: second steady-state frame at interval=1 -> zero redundant eglSwapInterval calls */
    BOOL r2 = swap_buffers(dc);
    if (r2 && s_last_iv == 1 && s_iv_calls == 1 && s_swaps == 2 && !tmp->frame_pending) bits |= 0x02;
    /* bit 2: switch to interval=0 -> eglSwapInterval(0) */
    tmp->interval = 0;
    BOOL r3 = swap_buffers(dc);
    if (r3 && s_last_iv == 0 && s_iv_calls == 2 && s_swaps == 3) bits |= 0x04;
    /* bit 3: switch back to interval=1 -> eglSwapInterval(1) */
    tmp->interval = 1;
    BOOL r4 = swap_buffers(dc);
    if (r4 && s_last_iv == 1 && s_iv_calls == 3 && s_swaps == 4 && !tmp->frame_pending) bits |= 0x08;
    /* bit 4: paused/non-fifo (can_vsync=false) at interval=1 -> falls back to eglSwapInterval(0) */
    s_can_vsync = false;
    tmp->no_frames = true;
    tmp->swap_mon = -1;
    BOOL r5 = swap_buffers(dc);
    if (r5 && s_last_iv == 0 && s_iv_calls == 4 && s_swaps == 5) bits |= 0x10;
    /* bit 5: swrast (llvmpipe) at interval=1 -> stays at eglSwapInterval(0) */
    s_can_vsync = true;
    tmp->no_frames = false;
    tmp->egl_interval = -1;
    __atomic_store_n(&gl_swrast_state, 1, __ATOMIC_RELEASE);
    tmp->no_frames = true;
    tmp->swap_mon = -1;
    BOOL r6 = swap_buffers(dc);
    if (r6 && s_last_iv == 0 && s_iv_calls == 5 && s_swaps == 6) bits |= 0x20;
    /* bit 6: shown_st==1 (unconfigured) at interval=1 -> eglSwapInterval(0) */
    __atomic_store_n(&gl_swrast_state, 0, __ATOMIC_RELEASE);
    tmp->no_frames = false;
    tmp->egl_interval = 1;
    tmp->preconfig_swapped = false;
    s_shown = 1;
    BOOL r7 = swap_buffers(dc);
    if (r7 && s_last_iv == 0 && s_iv_calls == 6 && s_swaps == 7) bits |= 0x40;
    {
        pthread_mutex_lock(&gl_lock);
        cur_ctx = sv_ctx;
        cur_draw = sv_draw;
        gl_shown_state_hook = nullptr;
        gl_can_vsync_hook = nullptr;
        h_eglSwapBuffers = sv_swap;
        h_eglSwapInterval = sv_iv;
        if (prev) surfaces[hw] = prev;
        else surfaces.erase(hw);
        pthread_mutex_unlock(&gl_lock);
    }
    __atomic_store_n(&gl_swrast_state, sv_swrast, __ATOMIC_RELEASE);
    delete tmp;
    return bits;
}

/* user32 DestroyWindow; keep_format: the window lives on without its Wayland surface (re-parented into another
 * process's window, review 107 M4): its EGL surface goes (or switches to a pbuffer if currently bound), its pixel format stays */
static void gl_destroy_waiter_undo(void *p)
{
    auto *s = (glsurf *)p;
    if (!s) return;
    tt::PlainLock lk(gl_lock);
    if (s->destroy_waiters > 0) s->destroy_waiters--;
}
static void wait_in_swap_locked(glsurf *s, tt::UnwindUndo &dw_undo)
{
    if (s->in_swap <= 0) return;
    {
        tt::NoStop ns;
        s->destroy_waiters++;
        dw_undo.held(s);
    }
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    ts.tv_nsec += 200000000L;
    if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
    while (s->in_swap > 0)
        if (pthread_cond_clockwait(&gl_cond, &gl_lock, CLOCK_MONOTONIC, &ts) == ETIMEDOUT) break;
    {
        tt::NoStop ns;
        dw_undo.held(nullptr);
        if (s->destroy_waiters > 0) s->destroy_waiters--;
    }
}

void tt_gl_window_destroyed(HWND hwnd, bool keep_format)
{
    if (!keep_format) tt_vk_window_destroyed(hwnd);
    if (!gl_ok) return;
    EGLDisplay rebind_edpy = EGL_NO_DISPLAY;
    EGLSurface rebind_surf = EGL_NO_SURFACE;
    EGLContext rebind_ctx = EGL_NO_CONTEXT;
    EGLenum rebind_api = EGL_NONE;
    glsurf *rebind_pin = nullptr, *rebind_old = nullptr;
    tt::UnwindUndo dw_undo(nullptr, gl_destroy_waiter_undo, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    if (auto it = keep_format ? win_format_dc.end() : win_format_dc.find(hwnd); it != win_format_dc.end()) {
        HDC dc = it->second;
        win_format_dc.erase(it);
        pthread_mutex_unlock(&gl_lock);   /* lock order */
        bool live = tt_gdi_dc_window(dc) == hwnd;
        pthread_mutex_lock(&gl_lock);
        if (live && tt::try_hash_insert_probe(gone_dcs)) { gone_dcs.insert(dc); __atomic_store_n(&gone_dcs_live, 1u, __ATOMIC_RELEASE); }
    }
    if (!keep_format) win_format.erase(hwnd);
    auto it = surfaces.find(hwnd);
    if (it != surfaces.end()) {
        glsurf *s = it->second;
        if (keep_format && (cur_draw == s || cur_read == s) && cur_ctx) {
            /* Reparenting while bound: wait for any active swap, then detach wl_surface and keep the
             * existing EGLSurface alive so rendering and SwapBuffers continue seamlessly. If an active
             * swap outlives the wait, unlink role ownership from ww now (so tt_wl_destroy never touches
             * wl_surface/subsurface) and tear down those role objects once --s->in_swap == 0. */
            glsurf_ref_locked(s);
            wait_in_swap_locked(s, dw_undo);
            if (s->in_swap > 0) defer_detach_wayland_locked(s);
            else detach_wayland_locked(s);
            s->frame_pending = false;
            glsurf_unref_locked(s);
            pthread_mutex_unlock(&gl_lock);
            return;
        }
        __atomic_store_n(&s->dead, true, __ATOMIC_RELEASE);
        s->hwnd = nullptr;
        surfaces.erase(it);
        /* wake any thread waiting in wait_frame_seq */
        __atomic_add_fetch(&s->frame_seq, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, &s->frame_seq, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
        /* Wait briefly for any actively running h_eglSwapBuffers() to return before tearing down
         * wl_subsurface / wl_surface, so a concurrent subsurface commit never races compositor destroy. */
        wait_in_swap_locked(s, dw_undo);
        if (cur_draw != s && cur_read == s && cur_draw && cur_ctx) {
            /* Read window destroyed while draw window is still alive: keep draw surface bound. */
            rebind_old = cur_read;
            cur_read = cur_draw;
            glsurf_ref_locked(cur_read);
            if (!cur_ctx->is_peer && !cur_ctx->is_bitmap) {
                rebind_pin = cur_draw;
                glsurf_ref_locked(rebind_pin);
                rebind_edpy = cur_ctx->edpy;
                rebind_surf = egl_surf(cur_draw);
                rebind_ctx = cur_ctx->ctx;
                rebind_api = cur_ctx->api;
            } else {
                glsurf_unref_locked(rebind_old);
                rebind_old = nullptr;
            }
        }
        /* If cur_draw == s (window destroyed while current on this thread) or another thread holds a ref,
         * keep s refcounted and detach its wl_surface so GL commands keep working with GL_NO_ERROR until
         * wglMakeCurrent(NULL, NULL) drops the final ref and destroys s->surf + s->detached_wls.
         * Never tear down wl_subsurface/wp_viewport while h_eglSwapBuffers() is still executing: unlink
         * ownership from ww before returning (so tt_wl_destroy/sync_gl_children never touch them) and
         * destroy the role objects in finish_swap_locked() once --s->in_swap == 0. */
        if (s->refs > 1 && s->wayland && !s->detached_wls && !s->detached_role) {
            if (s->in_swap > 0) defer_detach_wayland_locked(s);
            else detach_wayland_locked(s);
        }
        glsurf_unref_locked(s);   /* drop surfaces-map ref; EGLSurface/wl_egl_window/wl_surface go once refs hit 0 */
    }
    pthread_mutex_unlock(&gl_lock);
    if (rebind_pin) {
        h_eglBindAPI(rebind_api);
        h_eglMakeCurrent(rebind_edpy, rebind_surf, rebind_surf, rebind_ctx);
        pthread_mutex_lock(&gl_lock);
        glsurf_unref_locked(rebind_pin);
        glsurf_unref_locked(rebind_old);
        pthread_mutex_unlock(&gl_lock);
    }
}

/* ------------------------------------------------------------------ pixel formats */

struct PFD {
    WORD nSize, nVersion; DWORD dwFlags; BYTE iPixelType, cColorBits, cRedBits, cRedShift, cGreenBits, cGreenShift,
    cBlueBits, cBlueShift, cAlphaBits, cAlphaShift, cAccumBits, cAccumRedBits, cAccumGreenBits, cAccumBlueBits,
    cAccumAlphaBits, cDepthBits, cStencilBits, cAuxBuffers, iLayerType, bReserved; DWORD dwLayerMask, dwVisibleMask, dwDamageMask;
};
static_assert(sizeof(PFD) == 40, "PIXELFORMATDESCRIPTOR");
enum : DWORD {
    PFD_DOUBLEBUFFER = 1, PFD_STEREO = 2, PFD_DRAW_TO_WINDOW = 4, PFD_DRAW_TO_BITMAP = 8, PFD_SUPPORT_GDI = 0x10,
    PFD_SUPPORT_OPENGL = 0x20, PFD_SWAP_EXCHANGE = 0x200, PFD_SUPPORT_COMPOSITION = 0x8000,
    PFD_DEPTH_DONTCARE = 0x20000000, PFD_DOUBLEBUFFER_DONTCARE = 0x40000000, PFD_STEREO_DONTCARE = 0x80000000,
};
static void describe(int i, PFD *p)
{
    const pixfmt &f = fmts[i - 1];
    memset(p, 0, sizeof *p);
    p->nSize = sizeof *p; p->nVersion = 1;
    p->dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_SUPPORT_COMPOSITION |
                 (f.dbl ? (DWORD)(PFD_DOUBLEBUFFER | PFD_SWAP_EXCHANGE) : 0u) |
                 (f.bitmap ? (DWORD)PFD_DRAW_TO_BITMAP : 0u) |
                 (f.gdi ? (DWORD)PFD_SUPPORT_GDI : 0u);
    p->iPixelType = 0;   /* PFD_TYPE_RGBA */
    p->cColorBits = (BYTE)f.color_bits;
    p->cRedBits = (BYTE)f.r_bits; p->cRedShift = (BYTE)f.r_shift;
    p->cGreenBits = (BYTE)f.g_bits; p->cGreenShift = (BYTE)f.g_shift;
    p->cBlueBits = (BYTE)f.b_bits; p->cBlueShift = (BYTE)f.b_shift;
    p->cAlphaBits = (BYTE)f.alpha; p->cAlphaShift = (BYTE)f.a_shift;
    p->cDepthBits = (BYTE)f.depth; p->cStencilBits = (BYTE)f.stencil;
}
static HWND format_window(HDC dc) { return tt_gdi_dc_window(dc); }

static WINAPI int tt_wglDescribePixelFormat(HDC dc, int i, UINT n, PFD *p)
{
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!gl_ready()) return 0;
    if (!p) return (int)fmts.size();
    if (i < 1 || i > (int)fmts.size() || n < sizeof(PFD) || !tt_mem_writable(p, sizeof(PFD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    PFD out{};
    describe(i, &out);
    if (!tt_poke_copy(p, &out, sizeof(PFD))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return (int)fmts.size();
}
static WINAPI TT_NOSP int tt_wglChoosePixelFormat(HDC dc, const PFD *want_in)
{
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }   /* as DescribePixelFormat (Win11 26100) */
    if (!gl_ready() || !want_in) return 0;
    PFD want{};
    if (!tt_peek_copy(&want, want_in, sizeof(want))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    int best = 0, best_score = 1 << 30;
    for (size_t i = 0; i < fmts.size(); i++) {
        const pixfmt &f = fmts[i];
        if (f.samples) continue;   /* ChoosePixelFormat never picks multisample formats */
        int score = 0;
        if ((want.dwFlags & PFD_DRAW_TO_BITMAP) && !f.bitmap) score += 20000;
        if ((want.dwFlags & PFD_SUPPORT_GDI) && !f.gdi) score += 20000;
        if (!(want.dwFlags & PFD_DOUBLEBUFFER_DONTCARE) && f.dbl != !!(want.dwFlags & PFD_DOUBLEBUFFER)) score += 10000;
        if (want.cColorBits) {
            if (f.color_bits < want.cColorBits) score += 4000 + (want.cColorBits - f.color_bits) * 10;
            else score += (f.color_bits - want.cColorBits) * 10;
        } else if (f.color_bits < 32) {
            score += 500;
        }
        if (want.cAlphaBits) { if (f.alpha < want.cAlphaBits) score += 2000 + (want.cAlphaBits - f.alpha); else score += f.alpha - want.cAlphaBits; }
        else if (f.alpha) score += 10;   /* prefer opaque XRGB unless alpha was requested */
        if (want.dwFlags & PFD_DEPTH_DONTCARE) {
            if (f.depth) score += 500;   /* prefer 0 depth when PFD_DEPTH_DONTCARE and no stencil forces depth */
        } else if (want.cDepthBits) {
            if (f.depth < want.cDepthBits) score += 1000 + (want.cDepthBits - f.depth);
            else score += f.depth - want.cDepthBits;
        }
        if (want.cStencilBits) { if (f.stencil < want.cStencilBits) score += 2000; else score += f.stencil - want.cStencilBits; }
        if (score < best_score) { best_score = score; best = (int)i + 1; }
    }
    return best;
}
static WINAPI BOOL tt_wglSetPixelFormat(HDC dc, int i, const PFD *p)
{
    (void)p;
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return FALSE; }
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (i < 1 || i > (int)fmts.size()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HWND w = format_window(dc);
    if (!w) {
        if (!fmts[i - 1].bitmap) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return FALSE; }
        pthread_mutex_lock(&dc_fmt_lock);
        auto it = dc_format.find(dc);
        DWORD err = 0;
        BOOL ok = it == dc_format.end() || it->second == i;
        if (!ok) {
            err = ERROR_INVALID_PIXEL_FORMAT;
        } else if (it == dc_format.end()) {
            if (!tt::try_hash_insert_probe(dc_format)) {
                ok = FALSE;
                err = ERROR_NOT_ENOUGH_MEMORY;
            } else {
                dc_format[dc] = i;
                __atomic_store_n(&dc_format_live, 1u, __ATOMIC_RELEASE);
            }
        }
        pthread_mutex_unlock(&dc_fmt_lock);
        if (ok && __atomic_load_n(&gone_dcs_live, __ATOMIC_ACQUIRE)) {
            pthread_mutex_lock(&gl_lock);
            gone_dcs.erase(dc);
            __atomic_store_n(&gone_dcs_live, gone_dcs.empty() ? 0u : 1u, __ATOMIC_RELEASE);
            pthread_mutex_unlock(&gl_lock);
        }
        if (!ok) tt_set_last_error(err);
        return ok;
    }
    pthread_mutex_lock(&gl_lock);
    auto it = win_format.find(w);
    DWORD err = 0;
    BOOL ok = it == win_format.end() || it->second == i;   /* a window's pixel format is set once */
    if (!ok) {
        err = ERROR_INVALID_PIXEL_FORMAT;
    } else {
        auto dit = win_format_dc.find(w);
        bool need_wf = (it == win_format.end());
        bool need_dc = (dit == win_format_dc.end());
        size_t b1 = 0, b2 = 0, need = 0;
        bool probe_ok = (!need_wf || tt::hash_insert_probe_bytes(win_format, &b1)) &&
                        (!need_dc || tt::hash_insert_probe_bytes(win_format_dc, &b2)) &&
                        !__builtin_add_overflow(b1, b2, &need) &&
                        (!need || tt::try_alloc_probe(need));
        if (!probe_ok) {
            ok = FALSE;
            err = ERROR_NOT_ENOUGH_MEMORY;
        } else {
            if (need_wf) win_format[w] = i;
            if (need_dc) win_format_dc[w] = dc;
            else dit->second = dc;
            if (gone_dcs.erase(dc)) __atomic_store_n(&gone_dcs_live, gone_dcs.empty() ? 0u : 1u, __ATOMIC_RELEASE);
        }
    }
    pthread_mutex_unlock(&gl_lock);
    if (!ok) tt_set_last_error(err);
    return ok;
}
static WINAPI int tt_wglGetPixelFormat(HDC dc)
{
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return 0; }
    HWND w = format_window(dc);
    int r = 0;
    if (w) {
        pthread_mutex_lock(&gl_lock);
        auto it = win_format.find(w);
        r = it == win_format.end() ? 0 : it->second;
        pthread_mutex_unlock(&gl_lock);
    } else {
        pthread_mutex_lock(&dc_fmt_lock);
        auto it = dc_format.find(dc);
        r = it == dc_format.end() ? 0 : it->second;
        pthread_mutex_unlock(&dc_fmt_lock);
    }
    return r;   /* 0: none set yet, the last error untouched (Windows) */
}

/* WGL_ARB_pixel_format */
enum : int {
    WGL_NUMBER_PIXEL_FORMATS_ARB = 0x2000, WGL_DRAW_TO_WINDOW_ARB = 0x2001, WGL_DRAW_TO_BITMAP_ARB = 0x2002,
    WGL_ACCELERATION_ARB = 0x2003, WGL_NEED_PALETTE_ARB = 0x2004, WGL_NEED_SYSTEM_PALETTE_ARB = 0x2005,
    WGL_SWAP_LAYER_BUFFERS_ARB = 0x2006, WGL_SWAP_METHOD_ARB = 0x2007, WGL_NUMBER_OVERLAYS_ARB = 0x2008,
    WGL_NUMBER_UNDERLAYS_ARB = 0x2009, WGL_TRANSPARENT_ARB = 0x200A, WGL_SHARE_DEPTH_ARB = 0x200C,
    WGL_SHARE_STENCIL_ARB = 0x200D, WGL_SHARE_ACCUM_ARB = 0x200E, WGL_SUPPORT_GDI_ARB = 0x200F,
    WGL_SUPPORT_OPENGL_ARB = 0x2010, WGL_DOUBLE_BUFFER_ARB = 0x2011, WGL_STEREO_ARB = 0x2012, WGL_PIXEL_TYPE_ARB = 0x2013,
    WGL_COLOR_BITS_ARB = 0x2014, WGL_RED_BITS_ARB = 0x2015, WGL_RED_SHIFT_ARB = 0x2016, WGL_GREEN_BITS_ARB = 0x2017,
    WGL_GREEN_SHIFT_ARB = 0x2018, WGL_BLUE_BITS_ARB = 0x2019, WGL_BLUE_SHIFT_ARB = 0x201A, WGL_ALPHA_BITS_ARB = 0x201B,
    WGL_ALPHA_SHIFT_ARB = 0x201C, WGL_ACCUM_BITS_ARB = 0x201D, WGL_ACCUM_RED_BITS_ARB = 0x201E, WGL_ACCUM_GREEN_BITS_ARB = 0x201F,
    WGL_ACCUM_BLUE_BITS_ARB = 0x2020, WGL_ACCUM_ALPHA_BITS_ARB = 0x2021, WGL_DEPTH_BITS_ARB = 0x2022, WGL_STENCIL_BITS_ARB = 0x2023,
    WGL_AUX_BUFFERS_ARB = 0x2024, WGL_DRAW_TO_PBUFFER_ARB = 0x202D, WGL_SAMPLE_BUFFERS_ARB = 0x2041, WGL_SAMPLES_ARB = 0x2042,
    WGL_FRAMEBUFFER_SRGB_CAPABLE_ARB = 0x20A9, WGL_COLORSPACE_EXT = 0x309D,
    WGL_FULL_ACCELERATION_ARB = 0x2027, WGL_SWAP_EXCHANGE_ARB = 0x2028, WGL_SWAP_UNDEFINED_ARB = 0x202A,
    WGL_TYPE_RGBA_ARB = 0x202B, WGL_COLORSPACE_SRGB_EXT = 0x3089,
};
static bool attrib_value(int fi, int a, int *v)
{
    const pixfmt &f = fmts[fi - 1];
    switch (a) {
    case WGL_NUMBER_PIXEL_FORMATS_ARB: *v = (int)fmts.size(); return true;
    case WGL_DRAW_TO_WINDOW_ARB: case WGL_SUPPORT_OPENGL_ARB: *v = 1; return true;
    case WGL_ACCELERATION_ARB: *v = WGL_FULL_ACCELERATION_ARB; return true;
    case WGL_SWAP_METHOD_ARB: *v = f.dbl ? WGL_SWAP_EXCHANGE_ARB : WGL_SWAP_UNDEFINED_ARB; return true;
    case WGL_DOUBLE_BUFFER_ARB: *v = f.dbl; return true;
    case WGL_PIXEL_TYPE_ARB: *v = WGL_TYPE_RGBA_ARB; return true;
    case WGL_COLOR_BITS_ARB: *v = f.color_bits; return true;
    case WGL_RED_BITS_ARB: *v = f.r_bits; return true;
    case WGL_GREEN_BITS_ARB: *v = f.g_bits; return true;
    case WGL_BLUE_BITS_ARB: *v = f.b_bits; return true;
    case WGL_ALPHA_BITS_ARB: *v = f.alpha; return true;
    case WGL_RED_SHIFT_ARB: *v = f.r_shift; return true;
    case WGL_GREEN_SHIFT_ARB: *v = f.g_shift; return true;
    case WGL_BLUE_SHIFT_ARB: *v = f.b_shift; return true;
    case WGL_ALPHA_SHIFT_ARB: *v = f.a_shift; return true;
    case WGL_DEPTH_BITS_ARB: *v = f.depth; return true;
    case WGL_STENCIL_BITS_ARB: *v = f.stencil; return true;
    case WGL_SAMPLE_BUFFERS_ARB: *v = f.samples ? 1 : 0; return true;
    case WGL_SAMPLES_ARB: *v = f.samples; return true;
    case WGL_FRAMEBUFFER_SRGB_CAPABLE_ARB: *v = has_colorspace; return true;
    case WGL_COLORSPACE_EXT: *v = WGL_COLORSPACE_SRGB_EXT; return true;
    case WGL_DRAW_TO_BITMAP_ARB: *v = f.bitmap ? 1 : 0; return true;
    case WGL_SUPPORT_GDI_ARB: *v = f.gdi ? 1 : 0; return true;
    case WGL_NEED_PALETTE_ARB: case WGL_NEED_SYSTEM_PALETTE_ARB: case WGL_SWAP_LAYER_BUFFERS_ARB:
    case WGL_NUMBER_OVERLAYS_ARB: case WGL_NUMBER_UNDERLAYS_ARB: case WGL_TRANSPARENT_ARB: case WGL_SHARE_DEPTH_ARB:
    case WGL_SHARE_STENCIL_ARB: case WGL_SHARE_ACCUM_ARB: case WGL_STEREO_ARB:
    case WGL_ACCUM_BITS_ARB: case WGL_ACCUM_RED_BITS_ARB: case WGL_ACCUM_GREEN_BITS_ARB: case WGL_ACCUM_BLUE_BITS_ARB:
    case WGL_ACCUM_ALPHA_BITS_ARB: case WGL_AUX_BUFFERS_ARB: case WGL_DRAW_TO_PBUFFER_ARB:
        *v = 0; return true;
    }
    return false;
}
static WINAPI BOOL tt_wglGetPixelFormatAttribivARB(HDC dc, int fi, int layer, UINT n, const int *attrs, int *vals)
{
    (void)dc;
    if (!gl_ready() || layer || !attrs || !vals || n > SIZE_MAX / sizeof(int) ||
        (n && (!tt_mem_readable(attrs, (size_t)n * sizeof(int)) || !tt_mem_writable(vals, (size_t)n * sizeof(int))))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    for (UINT i = 0; i < n; i++) {
        if (attrs[i] == WGL_NUMBER_PIXEL_FORMATS_ARB) { vals[i] = (int)fmts.size(); continue; }
        if (fi < 1 || fi > (int)fmts.size()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return FALSE; }
        if (!attrib_value(fi, attrs[i], &vals[i])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    }
    return TRUE;
}
static WINAPI BOOL tt_wglGetPixelFormatAttribfvARB(HDC dc, int fi, int layer, UINT n, const int *attrs, float *vals)
{
    (void)dc;
    if (!gl_ready() || layer || !attrs || !vals || n > SIZE_MAX / sizeof(float) ||
        (n && (!tt_mem_readable(attrs, (size_t)n * sizeof(int)) || !tt_mem_writable(vals, (size_t)n * sizeof(float))))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int iv[64];
    for (UINT off = 0; off < n; ) {
        UINT chunk = n - off < 64 ? n - off : 64;
        for (UINT i = 0; i < chunk; i++) {
            int a = attrs[off + i];
            if (a == WGL_NUMBER_PIXEL_FORMATS_ARB) { iv[i] = (int)fmts.size(); continue; }
            if (fi < 1 || fi > (int)fmts.size()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return FALSE; }
            if (!attrib_value(fi, a, &iv[i])) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        }
        for (UINT i = 0; i < chunk; i++) vals[off + i] = (float)iv[i];
        off += chunk;
    }
    return TRUE;
}
static WINAPI BOOL tt_wglChoosePixelFormatARB(HDC dc, const int *ia, const float *fa, UINT max, int *out, UINT *count)
{
    (void)dc;
    if (!gl_ready() || !count || !tt_mem_writable(count, sizeof(*count)) ||
        (out && max && !tt_mem_writable(out, sizeof(int)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    struct WglAttr { int k, v; };
    tt::TryBuf want_buf;
    if (ia) {
        for (const int *p = ia; ; p += 2) {
            int k = 0, v = 0;
            if (!tt_peek_copy(&k, p, sizeof(int))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!k) break;
            if (!tt_peek_copy(&v, p + 1, sizeof(int))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            WglAttr wa{ k, v };
            if (!want_buf.append(&wa, sizeof(wa))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
    }
    if (fa) {
        for (const float *p = fa; ; p += 2) {
            float kf = 0.0f, vf = 0.0f;
            if (!tt_peek_copy(&kf, p, sizeof(float))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (kf == 0.0f) break;
            if (!tt_peek_copy(&vf, p + 1, sizeof(float))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
            if (!std::isfinite(kf) || !std::isfinite(vf) ||
                kf < -2147483648.0f || kf >= 2147483648.0f ||
                vf < -2147483648.0f || vf >= 2147483648.0f) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            WglAttr wa{ (int)kf, (int)vf };
            if (!want_buf.append(&wa, sizeof(wa))) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        }
    }
    const WglAttr *want = (const WglAttr *)want_buf.data();
    size_t want_n = want_buf.size() / sizeof(WglAttr);
    std::vector<std::pair<int, int>> ok;   /* score, format */
    for (int fi = 1; fi <= (int)fmts.size(); fi++) {
        bool fits = true; int score = 0;
        for (size_t wi = 0; wi < want_n; wi++) {
            int a = want[wi].k, v = want[wi].v;
            int have;
            if (!attrib_value(fi, a, &have)) continue;   /* unknown attributes do not restrict */
            switch (a) {   /* exact matches; everything else is a minimum */
            case WGL_DRAW_TO_WINDOW_ARB: case WGL_DRAW_TO_BITMAP_ARB: case WGL_SUPPORT_OPENGL_ARB: case WGL_SUPPORT_GDI_ARB:
            case WGL_DOUBLE_BUFFER_ARB: case WGL_STEREO_ARB: case WGL_ACCELERATION_ARB:
            case WGL_DRAW_TO_PBUFFER_ARB: case WGL_NEED_PALETTE_ARB: case WGL_TRANSPARENT_ARB:
                if (a == WGL_ACCELERATION_ARB && v != WGL_FULL_ACCELERATION_ARB) fits = false;
                else if (a != WGL_ACCELERATION_ARB && (have != 0) != (v != 0)) fits = false;
                break;
            case WGL_PIXEL_TYPE_ARB: if (have != v) fits = false; break;
            case WGL_SWAP_METHOD_ARB: if (v != WGL_SWAP_UNDEFINED_ARB && have != v) fits = false; break;
            case WGL_COLORSPACE_EXT: break;
            case WGL_FRAMEBUFFER_SRGB_CAPABLE_ARB: if (v && !have) fits = false; break;
            default:
                if (have < v) fits = false;
                else score += (have - v) * (a == WGL_SAMPLES_ARB || a == WGL_SAMPLE_BUFFERS_ARB ? 100 : 1);
            }
        }
        if (fits) {
            if (!tt::try_vec_grow(ok, ok.size() + 1)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            ok.push_back({ score, fi });
        }
    }
    std::stable_sort(ok.begin(), ok.end(), [](auto &x, auto &y) {
        if (x.first != y.first) return x.first < y.first;
        const pixfmt &fx = fmts[x.second - 1], &fy = fmts[y.second - 1];
        if (fx.depth != fy.depth) return fx.depth < fy.depth;
        return fx.stencil < fy.stencil;
    });
    std::vector<int> res;
    size_t want_res = std::min<size_t>(ok.size(), max);
    if (want_res && !tt::try_vec_grow(res, want_res)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (auto &[s, fi] : ok) { if (res.size() >= max) break; res.push_back(fi); }
    if (out && !res.empty() && !tt_poke_copy(out, res.data(), res.size() * sizeof(int))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *count = (UINT)res.size();
    return TRUE;
}

/* ------------------------------------------------------------------ WGL contexts */

enum : int {
    WGL_CONTEXT_MAJOR_VERSION_ARB = 0x2091, WGL_CONTEXT_MINOR_VERSION_ARB = 0x2092, WGL_CONTEXT_LAYER_PLANE_ARB = 0x2093,
    WGL_CONTEXT_FLAGS_ARB = 0x2094, WGL_CONTEXT_PROFILE_MASK_ARB = 0x9126, WGL_CONTEXT_RESET_NOTIFICATION_STRATEGY_ARB = 0x8256,
    WGL_CONTEXT_OPENGL_NO_ERROR_ARB = 0x31B3, WGL_CONTEXT_RELEASE_BEHAVIOR_ARB = 0x2097,
    WGL_CONTEXT_DEBUG_BIT_ARB = 1, WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB = 2, WGL_CONTEXT_ROBUST_ACCESS_BIT_ARB = 4,
    WGL_CONTEXT_CORE_PROFILE_BIT_ARB = 1, WGL_CONTEXT_COMPATIBILITY_PROFILE_BIT_ARB = 2, WGL_CONTEXT_ES2_PROFILE_BIT_EXT = 4,
    WGL_LOSE_CONTEXT_ON_RESET_ARB = 0x8252,
};

static glctx *create_ctx(void *share_h, const egl_attrs &attrs, EGLenum api, int fmt, DWORD *err_out, bool use_pbuf_dpy = false)
{
    tt::UnwindUndo create_undo(nullptr, undo_creating, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    glctx *share = nullptr;
    if (share_h) {
        auto it = contexts.find(share_h);
        if (it == contexts.end()) {
            pthread_mutex_unlock(&gl_lock);
            if (err_out) *err_out = ERROR_INVALID_OPERATION_;
            return nullptr;
        }
        share = it->second;
    }
    std::shared_ptr<gl_share_group> group = share ? share->group : tt::try_make_shared<gl_share_group>();
    if (!group) {
        pthread_mutex_unlock(&gl_lock);
        if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
        return nullptr;
    }
    EGLContext share_ectx = share ? share->ctx : EGL_NO_CONTEXT;
    EGLDisplay edpy = share ? share->edpy : (use_pbuf_dpy && pbuf_dpy != EGL_NO_DISPLAY ? pbuf_dpy : dpy);
    if (share) {
        group->creating++;
        create_undo.held(group.get());
        tt_nosuspend_enter();
    }
    pthread_mutex_unlock(&gl_lock);   /* (bug: the driver takes milliseconds, SwapBuffers of the other threads waited for it) */
    bool no_cfg = (edpy == pbuf_dpy) ? pbuf_has_no_config : has_no_config;
    EGLenum prev_api = h_eglQueryAPI ? h_eglQueryAPI() : (cur_ctx ? cur_ctx->api : EGL_OPENGL_API);
    if (prev_api != api) h_eglBindAPI(api);
    const pixfmt &pf = fmts[(fmt > 0 && (size_t)fmt <= fmts.size()) ? fmt - 1 : 0];
    EGLConfig cfg = no_cfg ? EGL_NO_CONFIG_KHR : (edpy == pbuf_dpy && pf.sl_cfg ? pf.sl_cfg : pf.cfg);
    EGLContext e = h_eglCreateContext(edpy, cfg, share_ectx, attrs.data());
    EGLint err = e == EGL_NO_CONTEXT ? h_eglGetError() : EGL_SUCCESS;
    if (prev_api != api && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
    if (share) creation_done(group.get(), &create_undo);
    if (e == EGL_NO_CONTEXT) {
        static unsigned nlog;
        if (__builtin_expect(tt_debug, 0)) gl_log_capped(&nlog, "eglCreateContext(api=%#x, share=%p) failed: %#x", (unsigned)api, share_h, err);
        return nullptr;
    }
    glctx *c = new (std::nothrow) glctx();
    if (!c) { h_eglDestroyContext(edpy, e); if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY; return nullptr; }
    c->magic = CTX_MAGIC; c->edpy = edpy; c->ctx = e; c->attrs = attrs; c->api = api; c->fmt = fmt; c->is_shared = (share != nullptr);
    c->group = std::move(group);
    c->dbg_id = alloc_dbg_id();
    pthread_mutex_lock(&gl_lock);
    if (!tt::try_hash_insert_probe(contexts)) {
        pthread_mutex_unlock(&gl_lock);
        h_eglDestroyContext(edpy, e);
        delete c;
        if (err_out) *err_out = ERROR_NOT_ENOUGH_MEMORY;
        return nullptr;
    }
    contexts[c] = c;
    pthread_mutex_unlock(&gl_lock);
    if (!share) gl_save_skipped(true);
    return c;
}
static WINAPI TT_NOSP bool valid_dc(HDC dc)
{
    if (!dc) return false;
    typedef DWORD (WINAPI *got_t)(HANDLE);
    static void *slot_;
    auto fn = (got_t)tt_cached_builtin(&slot_, "gdi32", "GetObjectType");
    if (!fn) return true;
    DWORD t = fn(dc);
    return t == 3 /* OBJ_DC */ || t == 10 /* OBJ_MEMDC */;
}
struct bmp_dc_info { bool is_bmp = false; int w = 1, h = 1, bpp = 32; };
static bmp_dc_info query_bmp_dc(HDC dc)
{
    bmp_dc_info info;
    if (format_window(dc) != nullptr) return info;
    info.is_bmp = true;
    gdi_lock_hold g;
    gdi_dc *gdc = gdi_get_dc(dc);
    gdi_bitmap *b = gdc ? gdc->surface : nullptr;
    if (b && b->w > 0 && b->h > 0) { info.w = b->w; info.h = b->h; info.bpp = b->bpp; }
    return info;
}
static WINAPI void *tt_wglCreateContextAttribsARB(HDC dc, void *share_h, const int *a)
{
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return nullptr; }
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    int major = 1, minor = 0, flags = 0, profile = WGL_CONTEXT_CORE_PROFILE_BIT_ARB, reset = 0, no_error = 0;
    if (a) {
        for (const int *p = a; ; p += 2) {
            int k = 0, v = 0;
            if (!tt_peek_copy(&k, p, sizeof(int))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
            if (!k) break;
            if (!tt_peek_copy(&v, p + 1, sizeof(int))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
            switch (k) {
            case WGL_CONTEXT_MAJOR_VERSION_ARB: major = v; break;
            case WGL_CONTEXT_MINOR_VERSION_ARB: minor = v; break;
            case WGL_CONTEXT_FLAGS_ARB: flags = v; break;
            case WGL_CONTEXT_PROFILE_MASK_ARB: profile = v; break;
            case WGL_CONTEXT_RESET_NOTIFICATION_STRATEGY_ARB: reset = v; break;
            case WGL_CONTEXT_OPENGL_NO_ERROR_ARB: no_error = v; break;
            case WGL_CONTEXT_LAYER_PLANE_ARB: if (v) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; } break;
            case WGL_CONTEXT_RELEASE_BEHAVIOR_ARB: break;
            default: tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
            }
        }
    }
    if (profile & ~7 || !profile || (profile & (profile - 1))) { tt_set_last_error(ERROR_INVALID_PROFILE_ARB); return nullptr; }
    EGLenum api = profile == WGL_CONTEXT_ES2_PROFILE_BIT_EXT ? EGL_OPENGL_ES_API : EGL_OPENGL_API;
    auto build_attrs = [&](int maj, int min, bool force_compat) {
        egl_attrs attrs;
        attrs.n = 0;
        auto put = [&](EGLint k, EGLint val) {
            if (attrs.n + 2 < 32) { attrs.v[attrs.n++] = k; attrs.v[attrs.n++] = val; }
        };
        put(EGL_CONTEXT_MAJOR_VERSION, maj);
        put(EGL_CONTEXT_MINOR_VERSION, min);
        if (api == EGL_OPENGL_API && (maj > 3 || (maj == 3 && min >= 2)))   /* profiles exist from 3.2 on */
            put(EGL_CONTEXT_OPENGL_PROFILE_MASK,
                (!force_compat && profile == WGL_CONTEXT_CORE_PROFILE_BIT_ARB)
                    ? EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT : EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT);
        if (flags & WGL_CONTEXT_DEBUG_BIT_ARB) put(EGL_CONTEXT_OPENGL_DEBUG, EGL_TRUE);
        if ((flags & WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB) && api == EGL_OPENGL_API && maj >= 3)
            put(EGL_CONTEXT_OPENGL_FORWARD_COMPATIBLE, EGL_TRUE);
        if (flags & WGL_CONTEXT_ROBUST_ACCESS_BIT_ARB) put(EGL_CONTEXT_OPENGL_ROBUST_ACCESS, EGL_TRUE);
        if (reset == WGL_LOSE_CONTEXT_ON_RESET_ARB) put(EGL_CONTEXT_OPENGL_RESET_NOTIFICATION_STRATEGY, EGL_LOSE_CONTEXT_ON_RESET);
        if (no_error && has_no_error) put(EGL_CONTEXT_OPENGL_NO_ERROR_KHR, EGL_TRUE);
        attrs.v[attrs.n++] = EGL_NONE;
        return attrs;
    };
    DWORD err = ERROR_INVALID_VERSION_ARB;
    int fmt = dc ? tt_wglGetPixelFormat(dc) : 0;
    bmp_dc_info bi = query_bmp_dc(dc);
    glctx *c = nullptr;
    bool used_compat_31 = false;
    /* WGL ICDs expose GL_ARB_compatibility on non-forward-compatible OpenGL 3.1 contexts, whereas Mesa EGL
     * upgrades a bare 3.1 request to a 4.6 core profile where glGetString(GL_EXTENSIONS) returns NULL. */
    if (api == EGL_OPENGL_API && major == 3 && minor == 1 && !(flags & WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB)) {
        c = create_ctx(share_h, build_attrs(3, 2, true), api, fmt, &err, bi.is_bmp);
        used_compat_31 = (c != nullptr);
    }
    if (!c && err != ERROR_INVALID_OPERATION_ && err != ERROR_NOT_ENOUGH_MEMORY)
        c = create_ctx(share_h, build_attrs(major, minor, false), api, fmt, &err, bi.is_bmp);
    if (!c) { tt_set_last_error(err); return nullptr; }
    if (bi.is_bmp) { c->is_bitmap = true; c->bmp_w = bi.w; c->bmp_h = bi.h; c->bmp_bpp = bi.bpp; }
    if (api == EGL_OPENGL_ES_API) {
        c->is_core = true;
    } else if (api == EGL_OPENGL_API) {
        bool fwd = (flags & WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB) != 0;
        c->is_core = (!used_compat_31 && (major > 3 || (major == 3 && minor >= 2)) && profile == WGL_CONTEXT_CORE_PROFILE_BIT_ARB) ||
                     (major == 3 && (minor == 0 || minor == 1) && fwd) ||
                     (!used_compat_31 && major == 3 && minor == 1);
        /* Match Windows 11 ICD version reporting for explicit 3.0 fwd, 3.1, and 3.2+ core requests. */
        bool exact_ver = (major == 3 && minor == 0 && fwd) ||
                         (major == 3 && minor == 1) ||
                         ((major > 3 || (major == 3 && minor >= 2)) && profile == WGL_CONTEXT_CORE_PROFILE_BIT_ARB);
        if (exact_ver) { c->report_major = major; c->report_minor = minor; }
    }
    return c;
}
static WINAPI void *tt_wglCreateContext(HDC dc)
{
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return nullptr; }
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    /* the newest compatibility-profile version, like a Windows ICD */
    int fmt = dc ? tt_wglGetPixelFormat(dc) : 0;
    /* a DC without a pixel format (SetPixelFormat first), as on Windows */
    if (!fmt) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return nullptr; }
    bmp_dc_info bi = query_bmp_dc(dc);
    DWORD err = ERROR_INVALID_PIXEL_FORMAT;
    glctx *c = create_ctx(nullptr, egl_attrs{}, EGL_OPENGL_API, fmt, &err, bi.is_bmp);
    if (!c) { tt_set_last_error(err); return nullptr; }
    if (bi.is_bmp) { c->is_bitmap = true; c->bmp_w = bi.w; c->bmp_h = bi.h; c->bmp_bpp = bi.bpp; }
    return c;
}
static WINAPI void *tt_wglCreateLayerContext(HDC dc, int layer)
{
    if (layer) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return tt_wglCreateContext(dc);
}
static WINAPI BOOL tt_wglDeleteContext(void *h)
{
    pid_t me = tt_tid_fast();
    tt::UnwindUndo late_undo(nullptr, glsurf_swap_undo, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    auto it = contexts.find(h);
    if (it == contexts.end()) { pthread_mutex_unlock(&gl_lock); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    glctx *c = it->second;
    if (c->owner && c->owner != me) { pthread_mutex_unlock(&gl_lock); tt_set_last_error(ERROR_BUSY_); return FALSE; }
    bool clr_core = false, clr_arb = false, clr_amd = false;
    pthread_mutex_lock(&dbg_lock);
    auto dit = dbg_slots.find(c->dbg_id);
    if (dit != dbg_slots.end()) {
        clr_core = dit->second.core_set;
        clr_arb = dit->second.arb_set;
        clr_amd = dit->second.amd_set;
        dbg_slots.erase(dit);
    }
    pthread_mutex_unlock(&dbg_lock);
    glsurf *late_swap = nullptr;
    EGLSurface late_surf = EGL_NO_SURFACE;
    HWND late_hw = nullptr;
    if (cur_ctx == c) {
        if (c->is_peer) {
            pthread_mutex_unlock(&gl_lock);
            gl_flush_peer_to_surf();
            pthread_mutex_lock(&gl_lock);
        } else if (cur_draw && __atomic_load_n(&cur_draw->cross_swap_pending, __ATOMIC_ACQUIRE) != 0u) {
            pthread_mutex_unlock(&gl_lock);
            gl_drain_cross_swap_if_pending();
            pthread_mutex_lock(&gl_lock);
        }
        if (cur_ctx == c) {
            {
                tt::NoSuspend ns;
                if (clr_core && p_glDebugMessageCallback) p_glDebugMessageCallback(nullptr, nullptr);
                if (clr_arb && p_glDebugMessageCallbackARB) p_glDebugMessageCallbackARB(nullptr, nullptr);
                if (clr_amd && p_glDebugMessageCallbackAMD) p_glDebugMessageCallbackAMD(nullptr, nullptr);
            }
            release_current_locked(&late_swap, &late_surf, &late_hw, &late_undo);
        }
    }
    contexts.erase(h);
    if (c->is_peer) __atomic_sub_fetch(&peer_ctx_count, 1u, __ATOMIC_RELEASE);
    EGLDisplay edpy = c->edpy;
    EGLContext ectx = c->ctx;
    EGLSurface bsurf = c->bmp_surf;
    EGLSurface psurf = c->peer_surf;
    pthread_mutex_unlock(&gl_lock);
    gl_finish_late_swap(late_swap, late_surf, late_hw, &late_undo);
    if (bsurf != EGL_NO_SURFACE) h_eglDestroySurface(edpy, bsurf);
    if (psurf != EGL_NO_SURFACE) h_eglDestroySurface(edpy, psurf);
    destroy_ectx(c->group.get(), edpy, ectx);
    tt::kill_magic(c->magic);
    delete c;
    return TRUE;
}
static WINAPI BOOL tt_wglMakeCurrent(HDC dc, void *h) { return make_current(dc, dc, h); }
static WINAPI BOOL tt_wglMakeContextCurrentARB(HDC draw, HDC read, void *h) { return make_current(draw, read, h); }
static WINAPI void *tt_wglGetCurrentContext(void) { return cur_ctx; }
/* glu32's mipmap code (third_party/glu/wine/mipmap.c): fails without a current context, as Windows' does */
extern "C" void *tt_gl_current_context(void) { return cur_ctx; }
static WINAPI HDC tt_wglGetCurrentDC(void) { return cur_dc; }
static WINAPI HDC tt_wglGetCurrentReadDCARB(void) { return cur_rdc; }

/* Snapshot GL state from an arbitrary context (gl_lock NOT held; ctx must not be owned by another thread). */
static bool snapshot_ctx_state(glctx *target, uint32_t mask, gl_state_snap *out)
{
    bool no_compat = target->is_core || target->api == EGL_OPENGL_ES_API;
    bool is_es = (target->api == EGL_OPENGL_ES_API);
    if (target == cur_ctx) {
        snapshot_gl_state(out, mask, no_compat, is_es);
        return true;
    }
    if (!target->used) return false;
    const pixfmt &pf = fmts[target->fmt > 0 && (size_t)target->fmt <= fmts.size() ? target->fmt - 1 : 0];
    EGLDisplay tdpy = target->edpy;
    EGLConfig tcfg = (tdpy == pbuf_dpy && pf.sl_cfg) ? pf.sl_cfg : (pf.pbuf_cfg ? pf.pbuf_cfg : pf.cfg);
    EGLSurface tmp = make_pbuffer_on(tdpy, tcfg, 1, 1);
    if (tmp == EGL_NO_SURFACE) return false;
    EGLenum prev_api = h_eglQueryAPI ? h_eglQueryAPI() : (cur_ctx ? cur_ctx->api : EGL_OPENGL_API);
    bool unbound_cur = (cur_ctx && (cur_ctx->edpy != tdpy || cur_ctx->api != target->api));
    if (unbound_cur) {
        h_eglBindAPI(cur_ctx->api);
        h_eglMakeCurrent(cur_ctx->edpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    }
    h_eglBindAPI(target->api);
    bool ok = h_eglMakeCurrent(tdpy, tmp, tmp, target->ctx) != 0;
    if (ok) {
        glctx *saved_cur = cur_ctx;
        cur_ctx = target;
        snapshot_gl_state(out, mask, no_compat, is_es);
        cur_ctx = saved_cur;
    }
    if (cur_ctx) {
        if (ok && (cur_ctx->edpy != tdpy || cur_ctx->api != target->api)) {
            h_eglBindAPI(target->api);
            h_eglMakeCurrent(tdpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        }
        if (ok || unbound_cur) {
            EGLSurface ds = ctx_cur_surf(cur_ctx, cur_draw);
            EGLSurface rs = ctx_cur_surf(cur_ctx, cur_read);
            h_eglBindAPI(cur_ctx->api);
            h_eglMakeCurrent(cur_ctx->edpy, ds, rs, cur_ctx->ctx);
        } else if (prev_api != target->api && prev_api != EGL_NONE) {
            h_eglBindAPI(prev_api);
        }
    } else {
        if (ok) {
            h_eglBindAPI(target->api);
            h_eglMakeCurrent(tdpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        }
        if (prev_api != target->api && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
    }
    h_eglDestroySurface(tdpy, tmp);
    return ok;
}

static int g_wgl_share_retry = -1;
static WINAPI __attribute__((noinline, cold)) bool wgl_share_retry_once_slow()
{
    const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_TEST_WGL_SHARE_RETRY");
    int exp = -1;
    if (!__atomic_compare_exchange_n(&g_wgl_share_retry, &exp, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return false;
    return h && !strcmp(h, "1") && e && !strcmp(e, "1");
}
static inline bool wgl_share_retry_once()
{
    if (__builtin_expect(__atomic_load_n(&g_wgl_share_retry, __ATOMIC_RELAXED) == 0, 1)) return false;
    return wgl_share_retry_once_slow();
}
/* EGL shares at creation: recreate `b` sharing with `a` as long as `b`'s share group has no shared objects yet,
 * preserving `b`'s GL state if it has already been used or is currently bound on this thread. */
static WINAPI BOOL tt_wglShareLists(void *ha, void *hb)
{
    pid_t me = tt_tid_fast();
    tt::UnwindUndo create_undo(nullptr, undo_creating, /*at_end=*/true);
    pthread_mutex_lock(&gl_lock);
    auto ita = contexts.find(ha), itb = contexts.find(hb);
    if (ita == contexts.end() || itb == contexts.end()) { pthread_mutex_unlock(&gl_lock); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    glctx *a = ita->second, *b = itb->second;
    if (a->is_bitmap != b->is_bitmap) { pthread_mutex_unlock(&gl_lock); tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return FALSE; }
    if (b->owner && b->owner != me) { pthread_mutex_unlock(&gl_lock); tt_set_last_error(ERROR_BUSY_); return FALSE; }
    if (b->group && __atomic_load_n(&b->group->has_objects, __ATOMIC_ACQUIRE)) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_BUSY_);
        return FALSE;
    }
    if (a == b || (a->group && a->group == b->group)) { pthread_mutex_unlock(&gl_lock); return TRUE; }
    bool b_cur = (cur_ctx == b);
    if (b->edpy != a->edpy && (b_cur || b->is_peer || b->is_bitmap)) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_OPERATION_);
        return FALSE;
    }
    bool b_used = b->used;
    bool b_core = b->is_core;
    EGLenum b_api = b->api;
    egl_attrs b_attrs = b->attrs;
    pid_t b_prev_owner = b->owner;
    gl_state_snap saved_st = {};
    bool have_st = false;
    if (b_used) {
        b->owner = me;   /* pin b while gl_lock is released for snapshot_ctx_state */
        pthread_mutex_unlock(&gl_lock);
        const uint32_t share_mask = GL_ENABLE_BIT | GL_DEPTH_BUFFER_BIT | GL_COLOR_BUFFER_BIT | GL_VIEWPORT_BIT | GL_HINT_BIT | GL_LIGHTING_BIT;
        have_st = snapshot_ctx_state(b, share_mask, &saved_st);
        pthread_mutex_lock(&gl_lock);
        ita = contexts.find(ha);
        itb = contexts.find(hb);
        if (ita == contexts.end() || itb == contexts.end()) {
            if (itb != contexts.end()) itb->second->owner = b_prev_owner;
            pthread_mutex_unlock(&gl_lock);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        a = ita->second;
        b = itb->second;
        if (b->group && __atomic_load_n(&b->group->has_objects, __ATOMIC_ACQUIRE)) {
            b->owner = b_prev_owner;
            pthread_mutex_unlock(&gl_lock);
            tt_set_last_error(ERROR_BUSY_);
            return FALSE;
        }
        if (a == b || (a->group && a->group == b->group)) {
            b->owner = b_prev_owner;
            pthread_mutex_unlock(&gl_lock);
            return TRUE;
        }
        if (b->edpy != a->edpy && (b_cur || b->is_peer || b->is_bitmap)) {
            b->owner = b_prev_owner;
            pthread_mutex_unlock(&gl_lock);
            tt_set_last_error(ERROR_INVALID_OPERATION_);
            return FALSE;
        }
    }
    EGLDisplay edpy = a->edpy;
    EGLContext a_ectx = a->ctx;
    int b_fmt = b->fmt;
    std::shared_ptr<gl_share_group> a_group = a->group, b_group = b->group;
    uintptr_t b_id = b->dbg_id;
    a_group->creating++;
    create_undo.held(a_group.get());
    tt_nosuspend_enter();
    pthread_mutex_unlock(&gl_lock);
    bool no_cfg = (edpy == pbuf_dpy) ? pbuf_has_no_config : has_no_config;
    EGLenum prev_api = h_eglQueryAPI ? h_eglQueryAPI() : (cur_ctx ? cur_ctx->api : EGL_OPENGL_API);
    if (prev_api != b_api) h_eglBindAPI(b_api);
    const pixfmt &pf = fmts[(b_fmt > 0 && (size_t)b_fmt <= fmts.size()) ? b_fmt - 1 : 0];
    EGLConfig cfg = no_cfg ? EGL_NO_CONFIG_KHR : (edpy == pbuf_dpy && pf.sl_cfg ? pf.sl_cfg : pf.cfg);
    EGLContext nc = h_eglCreateContext(edpy, cfg, a_ectx, b_attrs.data());
    if (prev_api != b_api && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
    creation_done(a_group.get(), &create_undo);
    pthread_mutex_lock(&gl_lock);
    itb = contexts.find(hb);
    if ((b_used && wgl_share_retry_once()) || itb == contexts.end() || itb->second->dbg_id != b_id || b->group != b_group || b->used != b_used || (b->owner && b->owner != me)) {
        /* another thread deleted, shared or used b meanwhile: as if it had come first */
        if (b_used && itb != contexts.end() && itb->second->dbg_id == b_id && itb->second->owner == me)
            itb->second->owner = b_prev_owner;
        pthread_mutex_unlock(&gl_lock);
        if (nc != EGL_NO_CONTEXT) h_eglDestroyContext(edpy, nc);
        return tt_wglShareLists(ha, hb);
    }
    if (nc == EGL_NO_CONTEXT) {
        b->owner = b_prev_owner;
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_OPERATION_);
        return FALSE;
    }
    EGLDisplay old_edpy = b->edpy;
    EGLContext old = b->ctx;
    b->edpy = edpy;
    b->ctx = nc;
    b->gen_fbos.clear();
    b->is_shared = true;
    b->group = a_group;
    b->owner = b_prev_owner;
    if (have_st && !b_cur) { b->pending_state = saved_st; b->has_pending_state = true; }
    EGLSurface cur_ds = b_cur ? ctx_cur_surf(b, cur_draw) : EGL_NO_SURFACE;
    EGLSurface cur_rs = b_cur ? ctx_cur_surf(b, cur_read) : EGL_NO_SURFACE;
    pthread_mutex_unlock(&gl_lock);

    if (b_cur) {
        h_eglBindAPI(b_api);
        if (old_edpy != edpy) h_eglMakeCurrent(old_edpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        h_eglMakeCurrent(edpy, cur_ds, cur_rs, nc);
        if (have_st) apply_gl_state(saved_st, b_core || b_api == EGL_OPENGL_ES_API, b_api == EGL_OPENGL_ES_API);
    }
    destroy_ectx(b_group.get(), old_edpy, old);
    return TRUE;
}
static WINAPI BOOL tt_wglCopyContext(void *ha, void *hb, UINT mask)
{
    if (!ha || !hb) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    /* Valid GL_*_BIT attrib mask: 0..0x000FFFFF | GL_MULTISAMPLE_BIT (0x20000000), or GL_ALL_ATTRIB_BITS (0xFFFFFFFF) */
    if (mask != 0xFFFFFFFFu && (mask & ~0x200FFFFFu)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pid_t me = tt_tid_fast();
    pthread_mutex_lock(&gl_lock);
    auto ita = contexts.find(ha), itb = contexts.find(hb);
    if (ita == contexts.end() || itb == contexts.end()) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    glctx *src = ita->second, *dst = itb->second;
    if (dst->owner != 0) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (src->owner != 0 && src->owner != me) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_BUSY_);
        return FALSE;
    }
    if (src->api != dst->api || (src->fmt && dst->fmt && !fmts_compatible(src->fmt, dst->fmt))) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT);
        return FALSE;
    }
    bool need_snap = (src != dst && mask != 0 && src->used);
    gl_state_snap st = {};
    bool have_st = false;
    if (need_snap) {
        pid_t src_prev_owner = src->owner;
        src->owner = me;
        dst->owner = me;
        pthread_mutex_unlock(&gl_lock);
        have_st = snapshot_ctx_state(src, mask, &st);
        pthread_mutex_lock(&gl_lock);
        ita = contexts.find(ha);
        itb = contexts.find(hb);
        if (ita != contexts.end()) ita->second->owner = src_prev_owner;
        if (itb != contexts.end()) itb->second->owner = 0;
        if (ita == contexts.end() || itb == contexts.end()) {
            pthread_mutex_unlock(&gl_lock);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        src = ita->second;
        dst = itb->second;
    }
    if (src != dst && mask != 0) {
        pthread_mutex_lock(&dbg_lock);
        auto sit = dbg_slots.find(src->dbg_id);
        if (sit != dbg_slots.end()) {
            gl_dbg_slot src_copy = sit->second;
            auto dit = dbg_slots.find(dst->dbg_id);
            if (dit == dbg_slots.end() && !tt::try_hash_insert_probe(dbg_slots)) {
                pthread_mutex_unlock(&dbg_lock);
                pthread_mutex_unlock(&gl_lock);
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            gl_dbg_slot &ds = (dit != dbg_slots.end()) ? dit->second : dbg_slots[dst->dbg_id];
            ds.dbg = src_copy.dbg;
            ds.dbg_user = src_copy.dbg_user;
            ds.dbg_amd = src_copy.dbg_amd;
            ds.dbg_amd_user = src_copy.dbg_amd_user;
        } else {
            auto dit = dbg_slots.find(dst->dbg_id);
            if (dit != dbg_slots.end()) {
                dit->second.dbg = nullptr; dit->second.dbg_user = nullptr;
                dit->second.dbg_amd = nullptr; dit->second.dbg_amd_user = nullptr;
            }
        }
        pthread_mutex_unlock(&dbg_lock);
    }
    if (have_st) {
        if (dst->has_pending_state) {
            /* Merge requested mask bits into dst->pending_state */
            gl_state_snap &d = dst->pending_state;
            if (mask & GL_ENABLE_BIT) {
                d.en_depth_test = st.en_depth_test; d.en_cull_face = st.en_cull_face; d.en_blend = st.en_blend;
                d.en_scissor_test = st.en_scissor_test; d.en_stencil_test = st.en_stencil_test; d.en_alpha_test = st.en_alpha_test;
                d.en_lighting = st.en_lighting; d.en_normalize = st.en_normalize; d.en_fog = st.en_fog;
                d.en_dither = st.en_dither; d.en_texture_2d = st.en_texture_2d;
            }
            if (mask & GL_DEPTH_BUFFER_BIT) { d.depth_func = st.depth_func; d.depth_writemask = st.depth_writemask; d.depth_clear = st.depth_clear; }
            if (mask & GL_COLOR_BUFFER_BIT) { memcpy(d.clear_color, st.clear_color, sizeof d.clear_color); memcpy(d.color_mask, st.color_mask, sizeof d.color_mask); }
            if (mask & GL_VIEWPORT_BIT) memcpy(d.viewport, st.viewport, sizeof d.viewport);
            if (mask & GL_HINT_BIT) { d.hint_persp = st.hint_persp; d.hint_point = st.hint_point; d.hint_line = st.hint_line; d.hint_poly = st.hint_poly; d.hint_fog = st.hint_fog; d.hint_ms_nv = st.hint_ms_nv; d.has_hint_ms_nv = st.has_hint_ms_nv; }
            if (mask & GL_LIGHTING_BIT) { d.shade_model = st.shade_model; memcpy(d.light_ambient, st.light_ambient, sizeof d.light_ambient); d.light_two_side = st.light_two_side; }
            d.mask |= mask;
        } else {
            dst->pending_state = st;
            dst->has_pending_state = true;
        }
    }
    pthread_mutex_unlock(&gl_lock);
    return TRUE;
}

static WINAPI BOOL tt_wglSwapIntervalEXT(int n)
{
    if (!cur_draw) { tt_set_last_error(ERROR_INVALID_OPERATION_); return FALSE; }
    pthread_mutex_lock(&gl_lock);
    cur_draw->interval = n;
    pthread_mutex_unlock(&gl_lock);
    return TRUE;
}
static WINAPI int tt_wglGetSwapIntervalEXT(void)
{
    if (!cur_draw) return 1;
    pthread_mutex_lock(&gl_lock);
    int iv = cur_draw->interval;
    pthread_mutex_unlock(&gl_lock);
    return iv;
}

static WINAPI BOOL tt_wglSwapBuffers(HDC dc) { return swap_buffers(dc); }
static WINAPI BOOL tt_wglSwapLayerBuffers(HDC dc, UINT planes) { return (planes & 1) ? swap_buffers(dc) : TRUE; }
struct WGLSWAP_ { HDC hdc; UINT flags; };
static WINAPI __attribute__((no_stack_protector)) DWORD tt_wglSwapMultipleBuffers(UINT n, const WGLSWAP_ *s)
{
    if (n == 0) return 0;
    if (n > 16 /* WGL_SWAPMULTIPLE_MAX */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    NTSTATUS pst = 0;
    if (!s || !tt_probe_read_range(s, (size_t)n * sizeof(WGLSWAP_), &pst)) {
        tt_set_last_error(s ? ERROR_NOACCESS : ERROR_INVALID_PARAMETER);
        return 0;
    }
    WGLSWAP_ local[16];
    memcpy(local, s, (size_t)n * sizeof(WGLSWAP_));
    DWORD r = 0;
    for (UINT i = 0; i < n; i++) if (swap_buffers(local[i].hdc)) r |= 1u << i;
    return r;
}

static const char wgl_extensions[] =
    "WGL_ARB_extensions_string WGL_EXT_extensions_string WGL_ARB_create_context WGL_ARB_create_context_profile "
    "WGL_ARB_create_context_robustness WGL_ARB_create_context_no_error WGL_EXT_create_context_es2_profile "
    "WGL_EXT_create_context_es_profile WGL_ARB_pixel_format WGL_ARB_multisample WGL_ARB_framebuffer_sRGB "
    "WGL_EXT_framebuffer_sRGB WGL_EXT_colorspace WGL_EXT_swap_control WGL_EXT_swap_control_tear WGL_ARB_make_current_read";
static const char *wgl_extensions_guest()
{
    static char *slot;
    return gl_guest_static_str(&slot, wgl_extensions, sizeof(wgl_extensions) - 1);
}
static WINAPI const char *tt_wglGetExtensionsStringARB(HDC dc) { (void)dc; return wgl_extensions_guest(); }
static WINAPI const char *tt_wglGetExtensionsStringEXT(void) { return wgl_extensions_guest(); }

/* ------------------------------------------------------------------ debug callbacks */

static void host_debug(GLenum src, GLenum type, GLuint id, GLenum sev, GLsizei len, const GLchar *msg, const void *user)
{
    app_debugproc fn = nullptr;
    const void *u = nullptr;
    pthread_mutex_lock(&dbg_lock);
    auto it = dbg_slots.find((uintptr_t)user);
    if (it != dbg_slots.end()) { fn = it->second.dbg; u = it->second.dbg_user; }
    pthread_mutex_unlock(&dbg_lock);
    if (!fn || !tt_code_callable((const void *)fn)) return;
    tt_ensure_thread();   /* the driver may report from a thread of its own (glthread) */
    tt::AppCall app;
    fn(src, type, id, sev, len, msg, u);
}
static void host_debug_amd(GLuint id, GLenum cat, GLenum sev, GLsizei len, const GLchar *msg, void *user)
{
    app_debugproc_amd fn = nullptr;
    void *u = nullptr;
    pthread_mutex_lock(&dbg_lock);
    auto it = dbg_slots.find((uintptr_t)user);
    if (it != dbg_slots.end()) { fn = it->second.dbg_amd; u = it->second.dbg_amd_user; }
    pthread_mutex_unlock(&dbg_lock);
    if (!fn || !tt_code_callable((const void *)fn)) return;
    tt_ensure_thread();
    tt::AppCall app;
    fn(id, cat, sev, len, msg, u);
}
/* the app's callbacks are ms_abi: stored, and a SysV trampoline registered in their place */
static WINAPI void tt_glDebugMessageCallback(GLDEBUGPROC cb, const void *user)
{
    if (!cur_ctx || !p_glDebugMessageCallback) return;
    if (cb && !tt_code_callable((const void *)cb)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    uintptr_t id = cur_ctx->dbg_id;
    pthread_mutex_lock(&dbg_lock);
    auto it = dbg_slots.find(id);
    if (it != dbg_slots.end() || cb) {
        if (it == dbg_slots.end() && !tt::try_hash_insert_probe(dbg_slots)) {
            pthread_mutex_unlock(&dbg_lock);
            gl_set_pending_error(GL_OUT_OF_MEMORY);
            return;
        }
        gl_dbg_slot &s = (it != dbg_slots.end()) ? it->second : dbg_slots[id];
        s.dbg = (app_debugproc)cb; s.dbg_user = user; s.core_set = cb != nullptr;
    }
    pthread_mutex_unlock(&dbg_lock);
    { tt::NoSuspend ns; p_glDebugMessageCallback(cb ? host_debug : nullptr, cb ? (void *)id : nullptr); }
}
static WINAPI void tt_glDebugMessageCallbackARB(GLDEBUGPROCARB cb, const void *user)
{
    if (!cur_ctx || !p_glDebugMessageCallbackARB) return;
    if (cb && !tt_code_callable((const void *)cb)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    uintptr_t id = cur_ctx->dbg_id;
    pthread_mutex_lock(&dbg_lock);
    auto it = dbg_slots.find(id);
    if (it != dbg_slots.end() || cb) {
        if (it == dbg_slots.end() && !tt::try_hash_insert_probe(dbg_slots)) {
            pthread_mutex_unlock(&dbg_lock);
            gl_set_pending_error(GL_OUT_OF_MEMORY);
            return;
        }
        gl_dbg_slot &s = (it != dbg_slots.end()) ? it->second : dbg_slots[id];
        s.dbg = (app_debugproc)cb; s.dbg_user = user; s.arb_set = cb != nullptr;
    }
    pthread_mutex_unlock(&dbg_lock);
    { tt::NoSuspend ns; p_glDebugMessageCallbackARB(cb ? host_debug : nullptr, cb ? (void *)id : nullptr); }
}
static WINAPI void tt_glDebugMessageCallbackAMD(GLDEBUGPROCAMD cb, void *user)
{
    if (!cur_ctx || !p_glDebugMessageCallbackAMD) return;
    if (cb && !tt_code_callable((const void *)cb)) { gl_set_pending_error(GL_INVALID_VALUE); return; }
    uintptr_t id = cur_ctx->dbg_id;
    pthread_mutex_lock(&dbg_lock);
    auto it = dbg_slots.find(id);
    if (it != dbg_slots.end() || cb) {
        if (it == dbg_slots.end() && !tt::try_hash_insert_probe(dbg_slots)) {
            pthread_mutex_unlock(&dbg_lock);
            gl_set_pending_error(GL_OUT_OF_MEMORY);
            return;
        }
        gl_dbg_slot &s = (it != dbg_slots.end()) ? it->second : dbg_slots[id];
        s.dbg_amd = (app_debugproc_amd)cb; s.dbg_amd_user = user; s.amd_set = cb != nullptr;
    }
    pthread_mutex_unlock(&dbg_lock);
    { tt::NoSuspend ns; p_glDebugMessageCallbackAMD(cb ? host_debug_amd : nullptr, cb ? (void *)id : nullptr); }
}

/* ------------------------------------------------------------------ fonts */

struct GLYPHMETRICS_ { UINT gmBlackBoxX, gmBlackBoxY; POINT gmptGlyphOrigin; short gmCellIncX, gmCellIncY; };
static BOOL use_font_bitmaps_gdi(HDC dc, DWORD first, DWORD count, DWORD base)
{
    /* Fallback for raster fonts (e.g. SYSTEM_FONT) where GetGlyphOutlineW fails on Windows:
     * render each glyph via GDI TextOutW into a scratch 32bpp DIB and pack 1bpp glBitmap rows. */
    typedef HDC (WINAPI *ccdc_t)(HDC);
    typedef BOOL (WINAPI *ddc_t)(HDC);
    typedef HGDIOBJ (WINAPI *gco_t)(HDC, UINT);
    typedef HGDIOBJ (WINAPI *so_t)(HDC, HGDIOBJ);
    typedef BOOL (WINAPI *do_t)(HGDIOBJ);
    typedef HGDIOBJ (WINAPI *cdib_t)(HDC, const void *, UINT, void **, HANDLE, DWORD);
    typedef COLORREF (WINAPI *sc_t)(HDC, COLORREF);
    typedef int (WINAPI *sbm_t)(HDC, int);
    typedef BOOL (WINAPI *gtep_t)(HDC, const WCHAR *, int, SIZE *);
    typedef BOOL (WINAPI *tow_t)(HDC, int, int, const WCHAR *, int);
    typedef BOOL (WINAPI *gtmw_t)(HDC, void *);
    static void *s_ccdc, *s_ddc, *s_gco, *s_so, *s_do, *s_cdib, *s_sbc, *s_stc, *s_sbm, *s_gtep, *s_tow, *s_gtmw;
    auto pCreateCompatibleDC = (ccdc_t)tt_cached_builtin(&s_ccdc, "gdi32", "CreateCompatibleDC");
    auto pDeleteDC = (ddc_t)tt_cached_builtin(&s_ddc, "gdi32", "DeleteDC");
    auto pGetCurrentObject = (gco_t)tt_cached_builtin(&s_gco, "gdi32", "GetCurrentObject");
    auto pSelectObject = (so_t)tt_cached_builtin(&s_so, "gdi32", "SelectObject");
    auto pDeleteObject = (do_t)tt_cached_builtin(&s_do, "gdi32", "DeleteObject");
    auto pCreateDIBSection = (cdib_t)tt_cached_builtin(&s_cdib, "gdi32", "CreateDIBSection");
    auto pSetBkColor = (sc_t)tt_cached_builtin(&s_sbc, "gdi32", "SetBkColor");
    auto pSetTextColor = (sc_t)tt_cached_builtin(&s_stc, "gdi32", "SetTextColor");
    auto pSetBkMode = (sbm_t)tt_cached_builtin(&s_sbm, "gdi32", "SetBkMode");
    auto pGetTextExtentPoint32W = (gtep_t)tt_cached_builtin(&s_gtep, "gdi32", "GetTextExtentPoint32W");
    auto pTextOutW = (tow_t)tt_cached_builtin(&s_tow, "gdi32", "TextOutW");
    auto pGetTextMetricsW = (gtmw_t)tt_cached_builtin(&s_gtmw, "gdi32", "GetTextMetricsW");
    if (!pCreateCompatibleDC || !pDeleteDC || !pGetCurrentObject || !pSelectObject || !pDeleteObject ||
        !pCreateDIBSection || !pSetBkColor || !pSetTextColor || !pSetBkMode || !pGetTextExtentPoint32W ||
        !pTextOutW || !pGetTextMetricsW) return FALSE;
    HGDIOBJ font = pGetCurrentObject(dc, 6 /* OBJ_FONT */);
    HDC mdc = pCreateCompatibleDC(dc);
    if (!mdc) return FALSE;
    HGDIOBJ old_font = font ? pSelectObject(mdc, font) : nullptr;
    struct { LONG tmHeight, tmAscent, tmDescent; BYTE pad[56]; } tm = {};
    if (!pGetTextMetricsW(mdc, &tm) || tm.tmHeight <= 0) {
        if (old_font) pSelectObject(mdc, old_font);
        pDeleteDC(mdc);
        return FALSE;
    }
    int cell_h = (int)tm.tmHeight;
    if (cell_h > INT_MAX / 2) {
        if (old_font) pSelectObject(mdc, old_font);
        pDeleteDC(mdc);
        return FALSE;
    }
    int cell_w = cell_h * 2;
    if (cell_w < 64) cell_w = 64;
    size_t dib_bytes = 0;
    if (!tt::checked_mul((size_t)cell_w, (size_t)cell_h, &dib_bytes) || !tt::checked_mul(dib_bytes, (size_t)4u, &dib_bytes)) {
        if (old_font) pSelectObject(mdc, old_font);
        pDeleteDC(mdc);
        return FALSE;
    }
    struct { DWORD biSize; LONG biWidth, biHeight; WORD biPlanes, biBitCount; DWORD biCompression, biSizeImage; LONG biXPels, biYPels; DWORD biClrUsed, biClrImportant; } bmi = {};
    bmi.biSize = sizeof bmi; bmi.biWidth = cell_w; bmi.biHeight = -cell_h; bmi.biPlanes = 1; bmi.biBitCount = 32;
    uint32_t *bits = nullptr;
    HGDIOBJ dib = pCreateDIBSection(mdc, &bmi, 0 /* DIB_RGB_COLORS */, (void **)&bits, nullptr, 0);
    if (!dib || !bits) {
        if (dib) pDeleteObject(dib);
        if (old_font) pSelectObject(mdc, old_font);
        pDeleteDC(mdc);
        return FALSE;
    }
    HGDIOBJ old_bmp = pSelectObject(mdc, dib);
    pSetBkMode(mdc, 2 /* OPAQUE */);
    pSetBkColor(mdc, 0);
    pSetTextColor(mdc, 0x00FFFFFF);
    std::unique_ptr<uint8_t[]> mono;
    size_t mono_cap = 0;
    for (DWORD i = 0; i < count; i++) {
        WCHAR ch = (WCHAR)(first + i);
        SIZE sz = {};
        if (!pGetTextExtentPoint32W(mdc, &ch, 1, &sz)) { sz.cx = 0; sz.cy = cell_h; }
        int gw = (int)sz.cx;
        if (gw > cell_w) gw = cell_w;
        memset(bits, 0, dib_bytes);
        if (gw > 0) pTextOutW(mdc, 0, 0, &ch, 1);
        if (gw <= 0) {
            tt::NoSuspend ns;
            p_glNewList(base + i, GL_COMPILE);
            p_glBitmap(0, 0, 0, 0, (GLfloat)sz.cx, 0, nullptr);
            p_glEndList();
        } else {
            size_t pitch = (((size_t)gw + 31u) / 32u) * 4u;
            size_t need = 0;
            if (!tt::checked_mul(pitch, (size_t)cell_h, &need)) {
                pSelectObject(mdc, old_bmp);
                if (old_font) pSelectObject(mdc, old_font);
                pDeleteObject(dib);
                pDeleteDC(mdc);
                return FALSE;
            }
            if (need > mono_cap) {
                mono.reset(new (std::nothrow) uint8_t[need]);
                if (!mono) {
                    pSelectObject(mdc, old_bmp);
                    if (old_font) pSelectObject(mdc, old_font);
                    pDeleteObject(dib);
                    pDeleteDC(mdc);
                    return FALSE;
                }
                mono_cap = need;
            }
            memset(mono.get(), 0, need);
            for (int y = 0; y < cell_h; y++) {
                const uint32_t *row = bits + (size_t)(cell_h - 1 - y) * (size_t)cell_w;
                uint8_t *dst = &mono[(size_t)y * pitch];
                for (int x = 0; x < gw; x++)
                    if (row[x] & 0x00FFFFFFu) dst[x / 8] |= (uint8_t)(0x80u >> (x % 8));
            }
            tt::NoSuspend ns;
            p_glNewList(base + i, GL_COMPILE);
            p_glBitmap((GLsizei)gw, (GLsizei)cell_h, 0.0f, (GLfloat)tm.tmDescent, (GLfloat)sz.cx, 0.0f, mono.get());
            p_glEndList();
        }
    }
    pSelectObject(mdc, old_bmp);
    if (old_font) pSelectObject(mdc, old_font);
    pDeleteObject(dib);
    pDeleteDC(mdc);
    return TRUE;
}
static BOOL use_font_bitmaps(HDC dc, DWORD first, DWORD count, DWORD base)
{
    if (!dc) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!cur_ctx || cur_ctx->is_core || cur_ctx->api == EGL_OPENGL_ES_API || !p_glNewList) {
        tt_set_last_error(ERROR_INVALID_OPERATION_);
        return FALSE;
    }
    static const struct { WORD f; short v; } mat[4] = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };   /* identity MAT2 */
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    auto bind_buf = __atomic_load_n(&real_glBindBuffer, __ATOMIC_ACQUIRE);
    GLint align = 4, rl = 0, sp = 0, sr = 0, lsb = 0, swap = 0, pbo = 0;
    {
        tt::NoSuspend ns;
        if (get_iv) {
            get_iv(GL_UNPACK_ALIGNMENT, &align);
            get_iv(GL_UNPACK_ROW_LENGTH, &rl);
            get_iv(GL_UNPACK_SKIP_PIXELS, &sp);
            get_iv(GL_UNPACK_SKIP_ROWS, &sr);
            get_iv(GL_UNPACK_LSB_FIRST, &lsb);
            get_iv(GL_UNPACK_SWAP_BYTES, &swap);
            get_iv(GL_PIXEL_UNPACK_BUFFER_BINDING, &pbo);
        }
        if (pbo && bind_buf) bind_buf(GL_PIXEL_UNPACK_BUFFER, 0);
        p_glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
        p_glPixelStorei(GL_UNPACK_ROW_LENGTH, 0);
        p_glPixelStorei(GL_UNPACK_SKIP_PIXELS, 0);
        p_glPixelStorei(GL_UNPACK_SKIP_ROWS, 0);
        p_glPixelStorei(GL_UNPACK_LSB_FIRST, 0);
        p_glPixelStorei(GL_UNPACK_SWAP_BYTES, 0);
    }
    uint8_t *buf = nullptr, *flip = nullptr;
    size_t buf_cap = 0, flip_cap = 0;
    auto restore_unpack = [&]() {
        free(buf);
        free(flip);
        tt::NoSuspend ns;
        p_glPixelStorei(GL_UNPACK_ALIGNMENT, align);
        p_glPixelStorei(GL_UNPACK_ROW_LENGTH, rl);
        p_glPixelStorei(GL_UNPACK_SKIP_PIXELS, sp);
        p_glPixelStorei(GL_UNPACK_SKIP_ROWS, sr);
        p_glPixelStorei(GL_UNPACK_LSB_FIRST, lsb);
        p_glPixelStorei(GL_UNPACK_SWAP_BYTES, swap);
        if (pbo && bind_buf) bind_buf(GL_PIXEL_UNPACK_BUFFER, (GLuint)pbo);
    };
    for (DWORD i = 0; i < count; i++) {
        GLYPHMETRICS_ gm = {};
        DWORD n = tt_gdi_glyph_outline(dc, first + i, 1 /* GGO_BITMAP */, &gm, 0, nullptr, mat);
        if (n == 0xFFFFFFFF) {
            BOOL ok = (i == 0) ? use_font_bitmaps_gdi(dc, first, count, base) : FALSE;
            restore_unpack();
            return ok;
        }
        DWORD n2 = 0;
        if (n) {
            if (n > buf_cap) {
                uint8_t *p = (uint8_t *)realloc(buf, n);
                if (!p) { restore_unpack(); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                buf = p; buf_cap = n;
            }
            memset(buf, 0, n);
            n2 = tt_gdi_glyph_outline(dc, first + i, 1, &gm, n, buf, mat);
            if (n2 == 0xFFFFFFFF || n2 > n) {
                restore_unpack();
                return FALSE;
            }
        }
        if (!n2) {
            tt::NoSuspend ns;
            p_glNewList(base + i, GL_COMPILE);
            p_glBitmap(0, 0, 0, 0, gm.gmCellIncX, gm.gmCellIncY, nullptr);
            p_glEndList();
        } else {   /* GDI rows go down, glBitmap rows go up */
            uint64_t pitch64 = (((uint64_t)gm.gmBlackBoxX + 31u) / 32u) * 4u;
            size_t pitch = (size_t)pitch64, need = 0;
            if (pitch64 > SIZE_MAX || !tt::checked_mul(pitch, (size_t)gm.gmBlackBoxY, &need) || need > n2) {
                restore_unpack();
                return FALSE;
            }
            if (!need) {
                tt::NoSuspend ns;
                p_glNewList(base + i, GL_COMPILE);
                p_glBitmap(0, 0, 0, 0, gm.gmCellIncX, gm.gmCellIncY, nullptr);
                p_glEndList();
                continue;
            }
            if (need > flip_cap) {
                uint8_t *p = (uint8_t *)realloc(flip, need);
                if (!p) { restore_unpack(); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                flip = p; flip_cap = need;
            }
            for (UINT y = 0; y < gm.gmBlackBoxY; y++) memcpy(flip + (size_t)y * pitch, buf + (size_t)(gm.gmBlackBoxY - 1 - y) * pitch, pitch);
            tt::NoSuspend ns;
            p_glNewList(base + i, GL_COMPILE);
            p_glBitmap((GLsizei)gm.gmBlackBoxX, (GLsizei)gm.gmBlackBoxY, (GLfloat)-gm.gmptGlyphOrigin.x,
                       (GLfloat)((int)gm.gmBlackBoxY - gm.gmptGlyphOrigin.y), gm.gmCellIncX, gm.gmCellIncY, flip);
            p_glEndList();
        }
    }
    restore_unpack();
    return TRUE;
}
static WINAPI BOOL tt_wglUseFontBitmapsW(HDC dc, DWORD first, DWORD count, DWORD base) { return use_font_bitmaps(dc, first, count, base); }
static WINAPI BOOL tt_wglUseFontBitmapsA(HDC dc, DWORD first, DWORD count, DWORD base) { return use_font_bitmaps(dc, first, count, base); }
struct POINTFLOAT_ { float x, y; };
struct GLYPHMETRICSFLOAT_ { float gmfBlackBoxX, gmfBlackBoxY; POINTFLOAT_ gmfptGlyphOrigin; float gmfCellIncX, gmfCellIncY; };
static_assert(sizeof(GLYPHMETRICSFLOAT_) == 24, "GLYPHMETRICSFLOAT");

namespace {
struct OutlinePt { float x, y; };

static bool flatten_qbezier(OutlinePt p0, OutlinePt p1, OutlinePt p2, float tol2, int depth, std::vector<OutlinePt> &out)
{
    if (depth >= 10) {
        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back(p2);
        return true;
    }
    float mx = 0.5f * (p0.x + p2.x), my = 0.5f * (p0.y + p2.y);
    float dx = p1.x - mx, dy = p1.y - my;
    if (dx * dx + dy * dy <= tol2) {
        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back(p2);
        return true;
    }
    OutlinePt q0 = { 0.5f * (p0.x + p1.x), 0.5f * (p0.y + p1.y) };
    OutlinePt q1 = { 0.5f * (p1.x + p2.x), 0.5f * (p1.y + p2.y) };
    OutlinePt m = { 0.5f * (q0.x + q1.x), 0.5f * (q0.y + q1.y) };
    return flatten_qbezier(p0, q0, m, tol2, depth + 1, out) && flatten_qbezier(m, q1, p2, tol2, depth + 1, out);
}

static bool flatten_cbezier(OutlinePt p0, OutlinePt p1, OutlinePt p2, OutlinePt p3, float tol2, int depth, std::vector<OutlinePt> &out)
{
    if (depth >= 10) {
        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back(p3);
        return true;
    }
    float ux = 3.f * p1.x - 2.f * p0.x - p3.x, uy = 3.f * p1.y - 2.f * p0.y - p3.y;
    float vx = 3.f * p2.x - 2.f * p3.x - p0.x, vy = 3.f * p2.y - 2.f * p3.y - p0.y;
    if (std::max(ux * ux, vx * vx) + std::max(uy * uy, vy * vy) <= 16.f * tol2) {
        if (!tt::try_vec_grow(out, out.size() + 1u)) return false;
        out.push_back(p3);
        return true;
    }
    OutlinePt a = { 0.5f * (p0.x + p1.x), 0.5f * (p0.y + p1.y) };
    OutlinePt b = { 0.5f * (p1.x + p2.x), 0.5f * (p1.y + p2.y) };
    OutlinePt c = { 0.5f * (p2.x + p3.x), 0.5f * (p2.y + p3.y) };
    OutlinePt d = { 0.5f * (a.x + b.x), 0.5f * (a.y + b.y) };
    OutlinePt e = { 0.5f * (b.x + c.x), 0.5f * (b.y + c.y) };
    OutlinePt m = { 0.5f * (d.x + e.x), 0.5f * (d.y + e.y) };
    return flatten_cbezier(p0, a, d, m, tol2, depth + 1, out) && flatten_cbezier(m, e, c, p3, tol2, depth + 1, out);
}

static float ring_area2(const std::vector<OutlinePt> &r)
{
    double a = 0.0;
    size_t n = r.size();
    for (size_t i = 0; i < n; i++) {
        const OutlinePt &p = r[i], &q = r[(i + 1) % n];
        a += (double)p.x * q.y - (double)q.x * p.y;
    }
    return (float)a;
}

static bool pt_in_ring(OutlinePt p, const std::vector<OutlinePt> &r)
{
    bool inside = false;
    size_t n = r.size();
    for (size_t i = 0, j = n - 1; i < n; j = i++) {
        float yi = r[i].y, yj = r[j].y;
        if (((yi > p.y) != (yj > p.y)) &&
            (p.x < (r[j].x - r[i].x) * (p.y - yi) / (yj - yi) + r[i].x))
            inside = !inside;
    }
    return inside;
}

static float cross2(OutlinePt a, OutlinePt b, OutlinePt c)
{
    return (b.x - a.x) * (c.y - a.y) - (b.y - a.y) * (c.x - a.x);
}

static bool pt_in_tri(OutlinePt p, OutlinePt a, OutlinePt b, OutlinePt c)
{
    float c1 = cross2(a, b, p), c2 = cross2(b, c, p), c3 = cross2(c, a, p);
    return c1 >= -1e-7f && c2 >= -1e-7f && c3 >= -1e-7f;
}

static bool segs_properly_intersect(OutlinePt a, OutlinePt b, OutlinePt c, OutlinePt d)
{
    float d1 = cross2(a, b, c), d2 = cross2(a, b, d);
    float d3 = cross2(c, d, a), d4 = cross2(c, d, b);
    return ((d1 > 1e-7f && d2 < -1e-7f) || (d1 < -1e-7f && d2 > 1e-7f)) &&
           ((d3 > 1e-7f && d4 < -1e-7f) || (d3 < -1e-7f && d4 > 1e-7f));
}

static bool bridge_clear(OutlinePt m, size_t vi, const std::vector<OutlinePt> &poly)
{
    size_t n = poly.size();
    OutlinePt p = poly[vi];
    for (size_t i = 0; i < n; i++) {
        size_t j = (i + 1) % n;
        if (i == vi || j == vi) continue;
        if (segs_properly_intersect(m, p, poly[i], poly[j])) return false;
    }
    return true;
}

/* Eberly's +X ray-cast + reflex-vertex rule for hole-to-outer bridge selection (verified against edges). */
static size_t pick_hole_bridge(OutlinePt m, const std::vector<OutlinePt> &poly)
{
    size_t n = poly.size();
    float best_ix = 1e30f;
    size_t hit_i = n;
    for (size_t i = 0; i < n; i++) {
        OutlinePt a = poly[i], b = poly[(i + 1) % n];
        if ((a.y <= m.y && b.y > m.y) || (b.y <= m.y && a.y > m.y)) {
            float t = (m.y - a.y) / (b.y - a.y);
            float ix = a.x + t * (b.x - a.x);
            if (ix >= m.x - 1e-6f && ix < best_ix) { best_ix = ix; hit_i = i; }
        }
    }
    if (hit_i < n) {
        size_t a_i = hit_i, b_i = (hit_i + 1) % n;
        size_t p_i = (poly[a_i].x >= poly[b_i].x) ? a_i : b_i;
        OutlinePt I = { best_ix, m.y }, P = poly[p_i];
        bool ccw_tri = cross2(m, I, P) >= 0.f;
        size_t best_r = p_i;
        float best_cos = -2.f, best_d2 = 1e30f;
        bool have_reflex = false;
        for (size_t i = 0; i < n; i++) {
            if (i == p_i) continue;
            OutlinePt prev = poly[(i + n - 1) % n], cur = poly[i], next = poly[(i + 1) % n];
            if (cross2(prev, cur, next) >= 0.f) continue;   /* only reflex vertices can obstruct M->P */
            if (cur.x < m.x - 1e-6f) continue;
            bool in = ccw_tri ? pt_in_tri(cur, m, I, P) : pt_in_tri(cur, m, P, I);
            if (!in) continue;
            float dx = cur.x - m.x, dy = cur.y - m.y;
            float d2 = dx * dx + dy * dy;
            float c = d2 > 1e-12f ? dx / sqrtf(d2) : 1.f;
            if (!have_reflex || c > best_cos + 1e-6f || (fabsf(c - best_cos) <= 1e-6f && d2 < best_d2)) {
                have_reflex = true; best_cos = c; best_d2 = d2; best_r = i;
            }
        }
        if (bridge_clear(m, best_r, poly)) return best_r;
    }
    size_t best_o = 0;
    float best_d2 = 1e30f;
    for (size_t i = 0; i < n; i++) {
        float dx = poly[i].x - m.x, dy = poly[i].y - m.y;
        float d2 = dx * dx + dy * dy;
        if (d2 < best_d2 && bridge_clear(m, i, poly)) { best_d2 = d2; best_o = i; }
    }
    if (best_d2 < 1e29f) return best_o;
    for (size_t i = 0; i < n; i++) {
        float dx = poly[i].x - m.x, dy = poly[i].y - m.y;
        float d2 = dx * dx + dy * dy;
        if (d2 < best_d2) { best_d2 = d2; best_o = i; }
    }
    return best_o;
}

static bool ear_clip_ccw(std::vector<OutlinePt> poly, std::vector<OutlinePt> &tris)
{
    size_t guard = poly.size() * 4u + 8u;
    while (poly.size() >= 3 && guard--) {
        size_t n = poly.size();
        size_t best = n;
        float best_area = -1.f;
        for (size_t i = 0; i < n; i++) {
            OutlinePt a = poly[(i + n - 1) % n], b = poly[i], c = poly[(i + 1) % n];
            float cr = cross2(a, b, c);
            if (cr <= 1e-9f) continue;
            bool blocked = false;
            for (size_t k = 0; k < n; k++) {
                if (k == i || k == (i + n - 1) % n || k == (i + 1) % n) continue;
                OutlinePt p = poly[k];
                if ((p.x == a.x && p.y == a.y) || (p.x == b.x && p.y == b.y) || (p.x == c.x && p.y == c.y)) continue;
                if (pt_in_tri(p, a, b, c)) { blocked = true; break; }
            }
            if (!blocked) { best = i; break; }
        }
        if (best == n) {
            for (size_t i = 0; i < n; i++) {
                float cr = fabsf(cross2(poly[(i + n - 1) % n], poly[i], poly[(i + 1) % n]));
                if (cr > best_area) { best_area = cr; best = i; }
            }
        }
        if (best == n) break;
        OutlinePt a = poly[(best + n - 1) % n], b = poly[best], c = poly[(best + 1) % n];
        if (fabsf(cross2(a, b, c)) > 1e-10f) {
            if (!tt::try_vec_grow(tris, tris.size() + 3u)) return false;
            tris.push_back(a);
            tris.push_back(b);
            tris.push_back(c);
        }
        poly.erase(poly.begin() + (ptrdiff_t)best);
    }
    return true;
}

/* Classify outer vs hole contours by nesting parity (handles both TrueType CW-outer and CFF/OTF CCW-outer),
 * orient outer rings CCW and holes CW (returned in oriented_rings for side-wall extrusion), and triangulate. */
static bool triangulate_contours(const std::vector<std::vector<OutlinePt>> &rings,
                                 std::vector<OutlinePt> &tris,
                                 std::vector<std::vector<OutlinePt>> &oriented_rings)
{
    struct ValidRing { size_t idx; float abs_area; int depth; };
    std::vector<ValidRing> valid;
    if (!tt::try_vec_grow(valid, rings.size())) return false;
    for (size_t i = 0; i < rings.size(); i++) {
        if (rings[i].size() < 3) continue;
        float a = fabsf(ring_area2(rings[i]));
        if (a < 1e-9f) continue;
        valid.push_back({ i, a, 0 });
    }
    for (size_t a = 0; a < valid.size(); a++) {
        int d = 0;
        OutlinePt sample = rings[valid[a].idx][0];
        for (size_t b = 0; b < valid.size(); b++) {
            if (a != b && valid[b].abs_area > valid[a].abs_area && pt_in_ring(sample, rings[valid[b].idx])) d++;
        }
        valid[a].depth = d;
    }
    struct Ring { std::vector<OutlinePt> pts; float abs_area; };
    std::vector<Ring> outers, holes;
    for (const auto &vr : valid) {
        std::vector<OutlinePt> r;
        if (!tt::try_vec_grow(r, rings[vr.idx].size())) return false;
        r.assign(rings[vr.idx].begin(), rings[vr.idx].end());
        float a = ring_area2(r);
        bool is_outer = (vr.depth & 1) == 0;
        if ((is_outer && a < 0.f) || (!is_outer && a > 0.f)) std::reverse(r.begin(), r.end());
        if (!tt::try_vec_grow(oriented_rings, oriented_rings.size() + 1u)) return false;
        oriented_rings.push_back(r);
        if (is_outer) {
            if (!tt::try_vec_grow(outers, outers.size() + 1u)) return false;
            outers.push_back(Ring{ std::move(r), vr.abs_area });
        } else {
            if (!tt::try_vec_grow(holes, holes.size() + 1u)) return false;
            holes.push_back(Ring{ std::move(r), vr.abs_area });
        }
    }
    std::vector<std::vector<size_t>> children;
    if (!tt::try_vec_grow(children, outers.size())) return false;
    children.resize(outers.size());
    for (size_t hi = 0; hi < holes.size(); hi++) {
        size_t owner = outers.size();
        float best_a = 1e30f;
        for (size_t oi = 0; oi < outers.size(); oi++) {
            if (outers[oi].abs_area > holes[hi].abs_area && outers[oi].abs_area < best_a &&
                pt_in_ring(holes[hi].pts[0], outers[oi].pts)) {
                best_a = outers[oi].abs_area;
                owner = oi;
            }
        }
        if (owner < outers.size()) {
            if (!tt::try_vec_grow(children[owner], children[owner].size() + 1u)) return false;
            children[owner].push_back(hi);
        }
    }
    for (size_t oi = 0; oi < outers.size(); oi++) {
        std::vector<OutlinePt> poly = std::move(outers[oi].pts);
        auto &ch = children[oi];
        /* Merge holes from rightmost max-X to leftmost so bridge segments stay clear of remaining holes. */
        std::sort(ch.begin(), ch.end(), [&](size_t a, size_t b) {
            float ma = -1e30f, mb = -1e30f;
            for (const auto &p : holes[a].pts) ma = std::max(ma, p.x);
            for (const auto &p : holes[b].pts) mb = std::max(mb, p.x);
            return ma > mb;
        });
        for (size_t hi : ch) {
            const auto &h = holes[hi].pts;
            size_t h_idx = 0;
            for (size_t i = 1; i < h.size(); i++)
                if (h[i].x > h[h_idx].x || (h[i].x == h[h_idx].x && h[i].y > h[h_idx].y)) h_idx = i;
            size_t best_o = pick_hole_bridge(h[h_idx], poly);
            std::vector<OutlinePt> merged;
            if (!tt::try_vec_grow(merged, poly.size() + h.size() + 2u)) return false;
            for (size_t i = 0; i <= best_o; i++) merged.push_back(poly[i]);
            for (size_t i = 0; i < h.size(); i++) merged.push_back(h[(h_idx + i) % h.size()]);
            merged.push_back(h[h_idx]);
            merged.push_back(poly[best_o]);
            for (size_t i = best_o + 1; i < poly.size(); i++) merged.push_back(poly[i]);
            poly.swap(merged);
        }
        if (!ear_clip_ccw(std::move(poly), tris)) return false;
    }
    return true;
}
} // namespace

static BOOL use_font_outlines(HDC dc, DWORD first, DWORD count, DWORD base, float deviation, float extrusion,
                              int format, GLYPHMETRICSFLOAT_ *lpgmf, bool ansi)
{
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!cur_ctx || cur_ctx->is_core || cur_ctx->api == EGL_OPENGL_ES_API ||
        !p_glNewList || !p_glEndList || !p_glBegin || !p_glEnd || !p_glVertex3f || !p_glNormal3f || !p_glTranslatef) {
        tt_set_last_error(ERROR_INVALID_OPERATION_);
        return FALSE;
    }
    /* Win11 26100 opengl32 sets ERROR_NOT_ENOUGH_MEMORY (8) on invalid format or negative extrusion. */
    if ((format != 0 /* WGL_FONT_LINES */ && format != 1 /* WGL_FONT_POLYGONS */) ||
        !std::isfinite(extrusion) || extrusion < 0.0f) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!std::isfinite(deviation) || deviation < 0.0f) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t gmf_bytes = 0;
    if (lpgmf && count) {
        if (!tt::checked_mul((size_t)count, sizeof(GLYPHMETRICSFLOAT_), &gmf_bytes) || !tt_mem_writable(lpgmf, gmf_bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    struct TM_W { LONG tmHeight, tmAscent, tmDescent, tmInternalLeading, tmExternalLeading, tmAveCharWidth, tmMaxCharWidth, tmWeight;
                  LONG tmOverhang, tmDigitizedAspectX, tmDigitizedAspectY; WCHAR tmFirstChar, tmLastChar, tmDefaultChar, tmBreakChar;
                  BYTE tmItalic, tmUnderlined, tmStruckOut, tmPitchAndFamily, tmCharSet; };
    auto pGetTM = (BOOL (WINAPI *)(HDC, TM_W *))tt_builtin_lookup("gdi32", "GetTextMetricsW");
    TM_W tm{};
    if (!pGetTM || !pGetTM(dc, &tm)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    if (!count) return TRUE;
    int em = (int)(tm.tmHeight - tm.tmInternalLeading);
    if (em <= 0) em = tm.tmHeight > 0 ? (int)tm.tmHeight : 1;
    float scale = 1.0f / (float)em;
    float tol = deviation > 0.0f ? std::max(deviation, 1e-4f) : std::max(scale * 0.5f, 0.002f);
    float tol2 = tol * tol;
    static const struct { WORD f; short v; } mat[4] = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };
    struct FreeRaw { uint8_t *p = nullptr; size_t cap = 0; ~FreeRaw() { free(p); } } buf;

    for (DWORD i = 0; i < count; i++) {
        UINT ch = first + i;
        if (ansi && ch >= 0x80u && ch <= 0xFFu) {
            char c1 = (char)ch;
            WCHAR w1 = 0;
            if (tt_acp_to_utf16(&c1, 1, &w1, 1) == 1) ch = w1;
        }
        GLYPHMETRICS_ gm{};
        DWORD n = tt_gdi_glyph_outline(dc, ch, 2 /* GGO_NATIVE */, &gm, 0, nullptr, mat);
        if (n == 0xFFFFFFFFu) {
            tt_set_last_error(ERROR_INVALID_FUNCTION);
            return FALSE;
        }
        DWORD n2 = 0;
        if (n) {
            if (n > buf.cap) {
                uint8_t *np = (uint8_t *)realloc(buf.p, n);
                if (!np) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                buf.p = np; buf.cap = n;
            }
            memset(buf.p, 0, n);
            n2 = tt_gdi_glyph_outline(dc, ch, 2 /* GGO_NATIVE */, &gm, n, buf.p, mat);
            if (n2 == 0xFFFFFFFFu || n2 > n) {
                tt_set_last_error(ERROR_INVALID_FUNCTION);
                return FALSE;
            }
        }
        GLYPHMETRICSFLOAT_ gmf{};
        gmf.gmfBlackBoxX = (float)gm.gmBlackBoxX * scale;
        gmf.gmfBlackBoxY = (float)gm.gmBlackBoxY * scale;
        gmf.gmfptGlyphOrigin.x = (float)gm.gmptGlyphOrigin.x * scale;
        gmf.gmfptGlyphOrigin.y = (float)gm.gmptGlyphOrigin.y * scale;
        gmf.gmfCellIncX = (float)gm.gmCellIncX * scale;
        gmf.gmfCellIncY = (float)gm.gmCellIncY * scale;

        std::vector<std::vector<OutlinePt>> rings;
        auto fx = [scale](const uint8_t *q) { int32_t v; memcpy(&v, q, 4); return (float)v * (scale / 65536.f); };
        auto rpt = [&](const uint8_t *q) { return OutlinePt{ fx(q), fx(q + 4) }; };
        size_t o = 0;
        while (o + 16 <= n2) {
            DWORD cb = 0;
            memcpy(&cb, buf.p + o, 4);
            if (cb < 16 || o + cb > n2) break;
            std::vector<OutlinePt> ring;
            OutlinePt start = rpt(buf.p + o + 8);
            if (!tt::try_vec_grow(ring, ring.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            ring.push_back(start);
            OutlinePt cur = start;
            size_t c = o + 16;
            while (c + 4 <= o + cb) {
                WORD type = 0, cpfx = 0;
                memcpy(&type, buf.p + c, 2);
                memcpy(&cpfx, buf.p + c + 2, 2);
                const uint8_t *q = buf.p + c + 4;
                if (c + 4 + 8 * (size_t)cpfx > o + cb) break;
                if (type == 1 /* TT_PRIM_LINE */) {
                    for (WORD k = 0; k < cpfx; k++) {
                        cur = rpt(q + 8 * k);
                        if (!tt::try_vec_grow(ring, ring.size() + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                        ring.push_back(cur);
                    }
                } else if (type == 2 /* TT_PRIM_QSPLINE */) {
                    for (WORD k = 0; k + 1 < cpfx; k++) {
                        OutlinePt ctl = rpt(q + 8 * k), nxt = rpt(q + 8 * (k + 1));
                        OutlinePt end = (k + 2 < cpfx) ? OutlinePt{ 0.5f * (ctl.x + nxt.x), 0.5f * (ctl.y + nxt.y) } : nxt;
                        if (!flatten_qbezier(cur, ctl, end, tol2, 0, ring)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                        cur = end;
                    }
                } else if (type == 3 /* TT_PRIM_CSPLINE */) {
                    for (WORD k = 0; k + 2 < cpfx; k += 3) {
                        OutlinePt p1 = rpt(q + 8 * k), p2 = rpt(q + 8 * (k + 1)), p3 = rpt(q + 8 * (k + 2));
                        if (!flatten_cbezier(cur, p1, p2, p3, tol2, 0, ring)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
                        cur = p3;
                    }
                }
                c += 4 + 8 * (size_t)cpfx;
            }
            /* Deduplicate consecutive/closing coincident points */
            std::vector<OutlinePt> clean;
            if (!tt::try_vec_grow(clean, ring.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            for (const auto &pt : ring) {
                if (clean.empty() || fabsf(pt.x - clean.back().x) > 1e-6f || fabsf(pt.y - clean.back().y) > 1e-6f)
                    clean.push_back(pt);
            }
            if (clean.size() > 1 && fabsf(clean.front().x - clean.back().x) <= 1e-6f &&
                fabsf(clean.front().y - clean.back().y) <= 1e-6f)
                clean.pop_back();
            if (clean.size() >= 2) {
                if (!tt::try_vec_grow(rings, rings.size() + 1u)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                rings.push_back(std::move(clean));
            }
            o += cb;
        }

        /* Triangulate BEFORE glNewList so any OOM fails cleanly without leaving a display list open. */
        std::vector<OutlinePt> tris;
        std::vector<std::vector<OutlinePt>> oriented_rings;
        if (format != 0 && !rings.empty()) {
            if (!triangulate_contours(rings, tris, oriented_rings)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
        }

        {
            tt::NoSuspend ns;
            p_glNewList(base + i, GL_COMPILE);
            if (!rings.empty()) {
                if (format == 0 /* WGL_FONT_LINES */) {
                    for (const auto &r : rings) {
                        p_glBegin(GL_LINE_LOOP);
                        for (const auto &pt : r) p_glVertex3f(pt.x, pt.y, 0.0f);
                        p_glEnd();
                        if (extrusion > 0.0f) {
                            p_glBegin(GL_LINE_LOOP);
                            for (const auto &pt : r) p_glVertex3f(pt.x, pt.y, -extrusion);
                            p_glEnd();
                            p_glBegin(GL_LINES);
                            for (const auto &pt : r) {
                                p_glVertex3f(pt.x, pt.y, 0.0f);
                                p_glVertex3f(pt.x, pt.y, -extrusion);
                            }
                            p_glEnd();
                        }
                    }
                } else {
                    if (!tris.empty()) {
                        p_glNormal3f(0.0f, 0.0f, 1.0f);
                        p_glBegin(GL_TRIANGLES);
                        for (const auto &pt : tris) p_glVertex3f(pt.x, pt.y, 0.0f);
                        p_glEnd();
                        if (extrusion > 0.0f) {
                            p_glNormal3f(0.0f, 0.0f, -1.0f);
                            p_glBegin(GL_TRIANGLES);
                            for (size_t t = 0; t + 2 < tris.size(); t += 3) {
                                p_glVertex3f(tris[t].x, tris[t].y, -extrusion);
                                p_glVertex3f(tris[t + 2].x, tris[t + 2].y, -extrusion);
                                p_glVertex3f(tris[t + 1].x, tris[t + 1].y, -extrusion);
                            }
                            p_glEnd();
                        }
                    }
                    if (extrusion > 0.0f) {
                        p_glBegin(GL_TRIANGLES);
                        for (const auto &orng : oriented_rings) {
                            size_t rn = orng.size();
                            for (size_t k = 0; k < rn; k++) {
                                /* orng is CCW for outer contours and CW for holes -> right-hand normal points outward */
                                OutlinePt p0 = orng[k], p1 = orng[(k + 1) % rn];
                                float dx = p1.x - p0.x, dy = p1.y - p0.y;
                                float len = sqrtf(dx * dx + dy * dy);
                                if (len > 1e-7f) p_glNormal3f(dy / len, -dx / len, 0.0f);
                                p_glVertex3f(p0.x, p0.y, 0.0f);
                                p_glVertex3f(p0.x, p0.y, -extrusion);
                                p_glVertex3f(p1.x, p1.y, -extrusion);
                                p_glVertex3f(p0.x, p0.y, 0.0f);
                                p_glVertex3f(p1.x, p1.y, -extrusion);
                                p_glVertex3f(p1.x, p1.y, 0.0f);
                            }
                        }
                        p_glEnd();
                    }
                }
            }
            p_glTranslatef(gmf.gmfCellIncX, gmf.gmfCellIncY, 0.0f);
            p_glEndList();
        }

        if (lpgmf && !tt_poke_copy(lpgmf + i, &gmf, sizeof(gmf))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    return TRUE;
}
static WINAPI BOOL tt_wglUseFontOutlinesW(HDC dc, DWORD first, DWORD count, DWORD base, float dev, float ext, int fmt, void *gmf)
{ return use_font_outlines(dc, first, count, base, dev, ext, fmt, (GLYPHMETRICSFLOAT_ *)gmf, false); }
static WINAPI BOOL tt_wglUseFontOutlinesA(HDC dc, DWORD first, DWORD count, DWORD base, float dev, float ext, int fmt, void *gmf)
{ return use_font_outlines(dc, first, count, base, dev, ext, fmt, (GLYPHMETRICSFLOAT_ *)gmf, true); }

/* Layer planes: describe() reports none (bReserved 0: EGL configs have no overlay or underlay planes), so
 * every plane call fails as an ICD without overlays does: no plane to describe, no palette (0 entries).
 * The palette calls use the DC's pixel format: none set gives ERROR_INVALID_PIXEL_FORMAT. */
static WINAPI BOOL tt_wglDescribeLayerPlane(HDC dc, int fmt, int plane, UINT n, void *out)
{
    if (!dc) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || n < 32u /* sizeof(LAYERPLANEDESCRIPTOR) */ || !tt_mem_writable(out, n)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int max_fmt = tt_wglDescribePixelFormat(dc, 1, 0, nullptr);
    if (fmt <= 0 || (max_fmt > 0 && fmt > max_fmt)) {
        tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT);
        return FALSE;
    }
    if (plane == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* EGL configs expose 0 overlay/underlay planes, so no layer plane index exists */
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static void no_layer_palette(HDC dc)
{
    tt_set_last_error(tt_wglGetPixelFormat(dc) ? (DWORD)ERROR_INVALID_PARAMETER : (DWORD)ERROR_INVALID_PIXEL_FORMAT);
}
static WINAPI int tt_wglGetLayerPaletteEntries(HDC dc, int plane, int first, int count, void *out)
{ (void)plane; (void)first; (void)count; (void)out; no_layer_palette(dc); return 0; }
static WINAPI int tt_wglSetLayerPaletteEntries(HDC dc, int plane, int first, int count, const void *in)
{ (void)plane; (void)first; (void)count; (void)in; no_layer_palette(dc); return 0; }
static WINAPI BOOL tt_wglRealizeLayerPalette(HDC dc, int plane, BOOL realize) { (void)plane; (void)realize; no_layer_palette(dc); return FALSE; }
static WINAPI void *tt_wglGetDefaultProcAddress(const char *name);

/* ------------------------------------------------------------------ wglGetProcAddress */

static const struct { const char *name; void *fn; } wgl_ext[] = {
    { "wglChoosePixelFormatARB", (void *)tt_wglChoosePixelFormatARB }, { "wglCreateContextAttribsARB", (void *)tt_wglCreateContextAttribsARB },
    { "wglGetCurrentReadDCARB", (void *)tt_wglGetCurrentReadDCARB }, { "wglGetExtensionsStringARB", (void *)tt_wglGetExtensionsStringARB },
    { "wglGetExtensionsStringEXT", (void *)tt_wglGetExtensionsStringEXT }, { "wglGetPixelFormatAttribfvARB", (void *)tt_wglGetPixelFormatAttribfvARB },
    { "wglGetPixelFormatAttribivARB", (void *)tt_wglGetPixelFormatAttribivARB }, { "wglGetSwapIntervalEXT", (void *)tt_wglGetSwapIntervalEXT },
    { "wglMakeContextCurrentARB", (void *)tt_wglMakeContextCurrentARB }, { "wglSwapIntervalEXT", (void *)tt_wglSwapIntervalEXT },
};
static const gl_func *gl_find(const char *name)
{
    size_t lo = 0, hi = sizeof gl_funcs / sizeof gl_funcs[0];
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(name, gl_funcs[mid].name);
        if (!c) return &gl_funcs[mid];
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return nullptr;
}
static const tt_export gl11_exports[] = { GL11_EXPORTS };
static bool is_gl11_export(const char *name)
{
    size_t lo = 0, hi = sizeof gl11_exports / sizeof gl11_exports[0];
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(name, gl11_exports[mid].name);
        if (!c) return true;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return false;
}
static const char *required_gl_ext(const char *name)
{
    /* Mesa/libglvnd's eglGetProcAddress returns a non-NULL generic stub for any gl* name,
     * even for unsupported vendor extensions; gate known vendor-extension families against GL_EXTENSIONS. */
    if (!strcmp(name, "glSignalVkFenceNV")) return "GL_NV_draw_vulkan_image";
    if (!strcmp(name, "glBlendBarrierNV")) return "GL_NV_blend_equation_advanced";
    if (!strcmp(name, "glBlendBarrierKHR")) return "GL_KHR_blend_equation_advanced";
    if (!strcmp(name, "glBeginTransformFeedbackNV") || !strcmp(name, "glEndTransformFeedbackNV"))
        return "GL_NV_transform_feedback";
    static const struct { const char *suf, *ext; } rules[] = {
        { "PathNV",               "GL_NV_path_rendering" },
        { "PathsNV",              "GL_NV_path_rendering" },
        { "ObjectBufferATI",      "GL_ATI_vertex_array_object" },
        { "CommandListNV",        "GL_NV_command_list" },
        { "CommandListsNV",       "GL_NV_command_list" },
        { "StateNV",              "GL_NV_command_list" },
        { "StatesNV",             "GL_NV_command_list" },
        { "DrawCommandsNV",       "GL_NV_command_list" },
        { "FenceAPPLE",           "GL_APPLE_fence" },
        { "FencesAPPLE",          "GL_APPLE_fence" },
        { "FenceNV",              "GL_NV_fence" },
        { "FencesNV",             "GL_NV_fence" },
        { "OcclusionQueryNV",     "GL_NV_occlusion_query" },
        { "OcclusionQueriesNV",   "GL_NV_occlusion_query" },
        { "TransformFeedbackNV",  "GL_NV_transform_feedback2" },
        { "TransformFeedbacksNV", "GL_NV_transform_feedback2" },
        { "VertexArrayAPPLE",     "GL_APPLE_vertex_array_object" },
        { "VertexArraysAPPLE",    "GL_APPLE_vertex_array_object" },
        { "ProgramNV",            "GL_NV_vertex_program" },
        { "ProgramsNV",           "GL_NV_vertex_program" },
        { "ShaderProgramEXT",     "GL_EXT_separate_shader_objects" },
        { "VertexShaderEXT",      "GL_EXT_vertex_shader" },
        { "VertexShadersEXT",     "GL_EXT_vertex_shader" },
        { "SemaphoreWin32HandleEXT", "GL_EXT_semaphore_win32" },
        { "SemaphoreWin32NameEXT",   "GL_EXT_semaphore_win32" },
        { "SemaphoreEXT",            "GL_EXT_semaphore" },
        { "SemaphoresEXT",           "GL_EXT_semaphore" },
        { "MemoryWin32HandleEXT",    "GL_EXT_memory_object_win32" },
        { "MemoryWin32NameEXT",      "GL_EXT_memory_object_win32" },
        { "MemoryObjectEXT",         "GL_EXT_memory_object" },
        { "MemoryObjectsEXT",        "GL_EXT_memory_object" },
    };
    size_t nlen = strlen(name);
    for (const auto &r : rules) {
        size_t slen = strlen(r.suf);
        if (nlen >= slen && memcmp(name + nlen - slen, r.suf, slen) == 0) return r.ext;
    }
    return nullptr;
}
static WINAPI void *tt_wglGetProcAddress(const char *name)
{
    if (!cur_ctx) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    std::string snap;
    if (!name || !tt_peek_guest_astr(name, snap) || snap.empty() || !gl_ready()) return nullptr;
    const char *nm = snap.c_str();
    if (is_gl11_export(nm)) { tt_set_last_error(ERROR_PROC_NOT_FOUND); return nullptr; }
    for (auto &e : wgl_ext) {
        if (!strcmp(e.name, nm)) {
            if (cur_ctx->is_bitmap && (!strcmp(nm, "wglGetExtensionsStringARB") || !strcmp(nm, "wglGetExtensionsStringEXT"))) {
                tt_set_last_error(ERROR_PROC_NOT_FOUND);
                return nullptr;
            }
            return e.fn;
        }
    }
    if (!strcmp(nm, "glBlendBarrier")) {
        if (p_glBlendBarrier && gl_ctx_has_ext("GL_ARB_ES3_2_compatibility")) return (void *)tt_glBlendBarrier;
        tt_set_last_error(ERROR_PROC_NOT_FOUND);
        return nullptr;
    }
    const char *req = required_gl_ext(nm);
    const gl_func *f = req && !gl_ctx_has_ext(req) ? nullptr : gl_find(nm);
    if (f && *f->host != (void *)gl_noop) return f->thunk;
    tt_set_last_error(ERROR_PROC_NOT_FOUND);
    return nullptr;
}
static WINAPI void *tt_wglGetDefaultProcAddress(const char *name)
{
    std::string snap;
    if (!name || !tt_peek_guest_astr(name, snap) || snap.empty() || !gl_ready()) return nullptr;
    const char *nm = snap.c_str();
    for (auto &e : wgl_ext) if (!strcmp(e.name, nm)) return e.fn;
    const gl_func *f = gl_find(nm);
    if (!f) return nullptr;
    void *cur = __atomic_load_n(f->host, __ATOMIC_ACQUIRE);
    if (cur == (void *)gl_noop && h_eglGetProcAddress) {
        if (void *p = (void *)h_eglGetProcAddress(nm)) {
            p = wrap_gl_win32_get(nm, p);
            __atomic_store_n(f->host, p, __ATOMIC_RELEASE);
            cur = p;
        }
    }
    return cur != (void *)gl_noop ? f->thunk : nullptr;
}
/* glu32 (src/glu.cpp): where the host function lands at the first WGL call; constant, never NULL (gl_noop) */
void **tt_gl_host_slot(const char *name) { const gl_func *f = gl_find(name); return f ? f->host : nullptr; }

/* gdi32: the same functions under their GDI names */
static WINAPI int tt_ChoosePixelFormat(HDC dc, const PFD *p) { return tt_wglChoosePixelFormat(dc, p); }
static WINAPI int tt_DescribePixelFormat(HDC dc, int i, UINT n, PFD *p) { return tt_wglDescribePixelFormat(dc, i, n, p); }
static WINAPI int tt_GetPixelFormat(HDC dc) { return tt_wglGetPixelFormat(dc); }
static WINAPI BOOL tt_SetPixelFormat(HDC dc, int i, const PFD *p) { return tt_wglSetPixelFormat(dc, i, p); }
static WINAPI BOOL tt_SwapBuffers(HDC dc) { return swap_buffers(dc); }

/* ------------------------------------------------------------------ Proton's GL texture -> dmabuf export
 * (wglWine*DmaBuf*): a GL_TEXTURE_2D of the current context becomes a dmabuf through
 * EGL_KHR_gl_texture_2D_image + EGL_MESA_image_dma_buf_export. Proton's HWND dmabuf producer channel
 * (wglWineHwndDmaBuf*) is the wire protocol between its wined3d and its Wayland driver; Titania
 * composes GL and Vulkan windows on Wayland itself and never uses wined3d, so that channel reports
 * "no channel" with the protocol's own result codes. */
struct wgl_dmabuf_desc_ { UINT fourcc, stride, offset; alignas(8) UINT64 modifier; };
static_assert(offsetof(wgl_dmabuf_desc_, fourcc) == 0 && offsetof(wgl_dmabuf_desc_, stride) == 4 &&
              offsetof(wgl_dmabuf_desc_, offset) == 8 && offsetof(wgl_dmabuf_desc_, modifier) == 16 &&
              sizeof(wgl_dmabuf_desc_) == 24 && alignof(wgl_dmabuf_desc_) == 8);
typedef EGLBoolean (*export_query_t)(EGLDisplay, void *, int *, int *, uint64_t *);
typedef EGLBoolean (*export_t)(EGLDisplay, void *, int *, EGLint *, EGLint *);
typedef void *(*create_image_t)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const intptr_t *);
typedef EGLBoolean (*destroy_image_t)(EGLDisplay, void *);
static bool dmabuf_export_ready(EGLDisplay edpy, export_query_t *q, export_t *e, create_image_t *c, destroy_image_t *d)
{
    pthread_once(&gl_once, gl_init);
    if (!gl_ok) return false;
    if (edpy == EGL_NO_DISPLAY) edpy = dpy;
    if (edpy == EGL_NO_DISPLAY) return false;
    const char *ext = h_eglQueryString(edpy, EGL_EXTENSIONS);
    if (!ext || !strstr(ext, "EGL_MESA_image_dma_buf_export") || !strstr(ext, "EGL_KHR_gl_texture_2D_image")) return false;
    *q = (export_query_t)h_eglGetProcAddress("eglExportDMABUFImageQueryMESA");
    *e = (export_t)h_eglGetProcAddress("eglExportDMABUFImageMESA");
    *c = (create_image_t)h_eglGetProcAddress("eglCreateImage");
    *d = (destroy_image_t)h_eglGetProcAddress("eglDestroyImage");
    return *q && *e && *c && *d;
}
static WINAPI BOOL tt_wglWineDmaBufExportSupportedWINE(void)
{
    export_query_t q; export_t e; create_image_t c; destroy_image_t d;
    return dmabuf_export_ready(cur_ctx ? cur_ctx->edpy : dpy, &q, &e, &c, &d);
}
static WINAPI BOOL tt_wglWineExportDmaBufWINE(unsigned texture, unsigned target, wgl_dmabuf_desc_ *desc, int *fd)
{
    if (fd && !tt_mem_writable(fd, sizeof(*fd))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (fd) *fd = -1;
    if (!desc || !fd || !tt_mem_writable(desc, sizeof(*desc)) || !texture || target != 0x0DE1 /* GL_TEXTURE_2D */) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    export_query_t q; export_t e; create_image_t c; destroy_image_t d;
    EGLDisplay edpy = cur_ctx ? cur_ctx->edpy : EGL_NO_DISPLAY;
    if (!cur_ctx || edpy == EGL_NO_DISPLAY || !dmabuf_export_ready(edpy, &q, &e, &c, &d)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    const intptr_t attrs[] = { 0x30BC /* EGL_GL_TEXTURE_LEVEL */, 0, EGL_NONE };
    int fourcc = 0, planes = 0, fds[4] = { -1, -1, -1, -1 };
    uint64_t mod[4] = {};
    EGLint strides[4] = {}, offsets[4] = {};
    BOOL ok = FALSE;
    {
        tt::NoSuspend ns;
        void *img = c(edpy, cur_ctx->ctx, 0x30B1 /* EGL_GL_TEXTURE_2D */, (EGLClientBuffer)(uintptr_t)texture, attrs);
        if (!img) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
        ok = q(edpy, img, &fourcc, &planes, mod) && planes == 1 && e(edpy, img, fds, strides, offsets);
        d(edpy, img);
    }
    if (!ok || fds[0] < 0) {
        for (int f : fds) if (f >= 0) close(f);
        tt_set_last_error(ERROR_NOT_SUPPORTED);   /* multi-plane or unexportable images */
        return FALSE;
    }
    /* Write fields individually so padding bytes 12..15 in guest memory stay untouched. */
    const UINT head[3] = { (UINT)fourcc, (UINT)strides[0], (UINT)offsets[0] };
    const UINT64 mod0 = mod[0];
    if (!tt_poke_copy(desc, head, sizeof(head)) ||
        !tt_poke_copy(&desc->modifier, &mod0, sizeof(mod0)) ||
        !tt_poke(fd, fds[0])) {
        for (int f : fds) if (f >= 0) close(f);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    for (int i = 1; i < 4; i++) if (fds[i] >= 0) close(fds[i]);
    return TRUE;
}
static WINAPI void tt_wglWineCloseDmaBufWINE(int fd) { if (fd >= 0) close(fd); }
enum { HWND_DMABUF_CHANNEL_ERROR_ = 2, HWND_DMABUF_CHANNEL_CLOSED_ = 3 };
static WINAPI int tt_wglWineHwndDmaBufOpenProducerWINE(HWND h) { (void)h; return -1; }
static WINAPI UINT tt_wglWineHwndDmaBufGetCapsWINE(HWND h, void *caps, void *mods, UINT max, UINT *count)
{
    (void)h; (void)mods; (void)max;
    if ((caps && !tt_mem_writable(caps, 8)) || (count && !tt_mem_writable(count, sizeof(*count)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (caps) tt_poke_zero(caps, 8);
    if (count) tt_poke(count, 0u);
    return 0;
}
static WINAPI void tt_wglWineHwndDmaBufCloseProducerWINE(HWND h, int fd) { (void)h; if (fd >= 0) close(fd); }
static WINAPI int tt_wglWineHwndDmaBufPublishWINE(HWND h, int ch, const void *desc, int fd) { (void)h; (void)ch; (void)fd; return desc ? HWND_DMABUF_CHANNEL_CLOSED_ : HWND_DMABUF_CHANNEL_ERROR_; }
static WINAPI int tt_wglWineHwndDmaBufDrainReleaseWINE(int ch, void *rel) { (void)ch; return rel ? HWND_DMABUF_CHANNEL_CLOSED_ : HWND_DMABUF_CHANNEL_ERROR_; }
TT_EXPORTS("opengl32", opengl32_dmabuf,
    TT_X(wglWineDmaBufExportSupportedWINE), TT_X(wglWineExportDmaBufWINE), TT_X(wglWineCloseDmaBufWINE),
    TT_X(wglWineHwndDmaBufOpenProducerWINE), TT_X(wglWineHwndDmaBufGetCapsWINE), TT_X(wglWineHwndDmaBufCloseProducerWINE),
    TT_X(wglWineHwndDmaBufPublishWINE), TT_X(wglWineHwndDmaBufDrainReleaseWINE))

static WINAPI BOOL tt_GlmfBeginGlsBlock(HDC hdc) { tt_set_last_error(hdc ? 120 /* ERROR_CALL_NOT_IMPLEMENTED */ : 6 /* ERROR_INVALID_HANDLE */); return FALSE; }
static WINAPI BOOL tt_GlmfCloseMetaFile(HDC hdc) { tt_set_last_error(hdc ? 120 : 6); return FALSE; }
static WINAPI BOOL tt_GlmfEndGlsBlock(HDC hdc) { tt_set_last_error(hdc ? 120 : 6); return FALSE; }
static WINAPI BOOL tt_GlmfEndPlayback(HDC hdc) { tt_set_last_error(hdc ? 120 : 6); return FALSE; }
static WINAPI BOOL tt_GlmfInitPlayback(HDC hdc, void *gls_bounds, void *pfd) { (void)gls_bounds; (void)pfd; tt_set_last_error(hdc ? 120 : 6); return FALSE; }
static WINAPI BOOL tt_GlmfPlayGlsRecord(HDC hdc, DWORD cb, const BYTE *pb, void *bounds) { (void)cb; (void)pb; (void)bounds; tt_set_last_error(hdc ? 120 : 6); return FALSE; }
static WINAPI DWORD tt_glDebugEntry(DWORD unknown1, DWORD unknown2) { (void)unknown1; (void)unknown2; return 0; }

TT_EXPORTS("opengl32", opengl32, GL11_EXPORTS,
    TT_X(GlmfBeginGlsBlock), TT_X(GlmfCloseMetaFile), TT_X(GlmfEndGlsBlock), TT_X(GlmfEndPlayback),
    TT_X(GlmfInitPlayback), TT_X(GlmfPlayGlsRecord), TT_X(glDebugEntry),
    TT_X(wglCreateContext), TT_X(wglCreateLayerContext), TT_X(wglDeleteContext), TT_X(wglMakeCurrent), TT_X(wglGetCurrentContext),
    TT_X(wglGetCurrentDC), TT_X(wglShareLists), TT_X(wglCopyContext), TT_X(wglGetProcAddress), TT_X(wglGetDefaultProcAddress),
    TT_X(wglChoosePixelFormat), TT_X(wglDescribePixelFormat), TT_X(wglGetPixelFormat), TT_X(wglSetPixelFormat), TT_X(wglSwapBuffers),
    TT_X(wglSwapLayerBuffers), TT_X(wglSwapMultipleBuffers), TT_X(wglUseFontBitmapsA), TT_X(wglUseFontBitmapsW),
    TT_X(wglUseFontOutlinesA), TT_X(wglUseFontOutlinesW), TT_X(wglDescribeLayerPlane), TT_X(wglGetLayerPaletteEntries),
    TT_X(wglSetLayerPaletteEntries), TT_X(wglRealizeLayerPalette))
TT_EXPORTS("gdi32", gdi32_gl, TT_X(ChoosePixelFormat), TT_X(DescribePixelFormat), { "GdiDescribePixelFormat", (void *)tt_DescribePixelFormat },
    TT_X(GetPixelFormat), TT_X(SetPixelFormat), TT_X(SwapBuffers))
