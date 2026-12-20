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
#include "user.h"
#include <GL/gl.h>
#include <GL/glext.h>
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <dlfcn.h>
#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <linux/futex.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <string>
#include <unordered_map>
#include <vector>

extern char *program_invocation_name, *program_invocation_short_name;
HWND tt_gdi_dc_window(HDC h);
DWORD tt_gdi_glyph_outline(HDC h, UINT ch, UINT fmt, void *gm, DWORD n, void *buf, const void *mat);
tt_thread *tt_ensure_thread(void);
struct tt_wl_child;
struct tt_wl_child *tt_wl_child_create(struct tt_wl_window *ww, HWND hwnd, void **display);
void *tt_wl_child_surface(struct tt_wl_child *c);
bool  tt_wl_child_sync(struct tt_wl_child *c, struct tt_wl_window *new_ww);
bool  tt_wl_child_frame(struct tt_wl_child *c, uint32_t *seq);
void *tt_wl_child_detach(struct tt_wl_child *c);
void  tt_wl_child_destroy(struct tt_wl_child *c);

/* the hand-written GL functions (gen_opengl.py SPECIAL) */
static WINAPI void tt_glDebugMessageCallback(GLDEBUGPROC cb, const void *user);
static WINAPI void tt_glDebugMessageCallbackARB(GLDEBUGPROCARB cb, const void *user);
static WINAPI void tt_glDebugMessageCallbackAMD(GLDEBUGPROCAMD cb, void *user);
#include "gl_thunks.inc"

/* every host slot holds this until the driver has the function: a GL call without WGL (or after EGL failed) is a
 * no-op returning 0, as on Windows. Host ABI, the caller pops its arguments, so it fits every signature. */
static void *gl_noop() { return nullptr; }
__attribute__((constructor)) static void gl_noop_slots() { for (const gl_func &f : gl_funcs) *f.host = (void *)gl_noop; }

enum : DWORD {
    ERROR_INVALID_PIXEL_FORMAT = 2000, ERROR_BUSY_ = 170, ERROR_INVALID_OPERATION_ = 4317,
    ERROR_INVALID_VERSION_ARB = 0x2095, ERROR_INVALID_PROFILE_ARB = 0x2096,
};

/* ------------------------------------------------------------------ host EGL */

#define EGL_FUNCS(X) X(eglGetProcAddress) X(eglGetPlatformDisplay) X(eglInitialize) X(eglBindAPI) X(eglQueryAPI) X(eglChooseConfig) \
    X(eglGetConfigAttrib) X(eglCreateContext) X(eglDestroyContext) X(eglMakeCurrent) X(eglCreatePlatformWindowSurface) \
    X(eglCreatePbufferSurface) X(eglDestroySurface) X(eglSwapBuffers) X(eglSwapInterval) X(eglGetError) X(eglQueryString) \
    X(eglSurfaceAttrib)
#define X(n) static decltype(&::n) h_##n;
EGL_FUNCS(X)
#undef X
static struct wl_egl_window *(*h_wl_egl_window_create)(void *surface, int w, int h);
static void (*h_wl_egl_window_destroy)(struct wl_egl_window *);
static void (*h_wl_egl_window_resize)(struct wl_egl_window *, int w, int h, int dx, int dy);

struct pixfmt { int alpha, depth, stencil, samples; bool dbl; EGLConfig cfg; };

static pthread_once_t gl_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t gl_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gl_cond;
static bool gl_ok, gl_wayland, has_no_config, has_colorspace, has_no_error;
static EGLDisplay dpy = EGL_NO_DISPLAY;
static std::vector<pixfmt> fmts;   /* index + 1 = pixel format number */
static std::unordered_map<HWND, int> win_format;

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
                    EGLint a[] = { EGL_RENDERABLE_TYPE, EGL_OPENGL_BIT, EGL_SURFACE_TYPE, gl_wayland ? EGL_WINDOW_BIT : EGL_PBUFFER_BIT,
                                   EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, want_al,
                                   EGL_DEPTH_SIZE, d[0], EGL_STENCIL_SIZE, d[1], EGL_SAMPLE_BUFFERS, sm ? 1 : 0, EGL_SAMPLES, sm,
                                   EGL_NONE };
                    EGLConfig cfgs[64]; EGLint n = 0;
                    if (!h_eglChooseConfig(dpy, a, cfgs, 64, &n)) continue;
                    for (int i = 0; i < n; i++) {
                        EGLint r, al, dp, st, sa;
                        h_eglGetConfigAttrib(dpy, cfgs[i], EGL_RED_SIZE, &r); h_eglGetConfigAttrib(dpy, cfgs[i], EGL_ALPHA_SIZE, &al);
                        h_eglGetConfigAttrib(dpy, cfgs[i], EGL_DEPTH_SIZE, &dp); h_eglGetConfigAttrib(dpy, cfgs[i], EGL_STENCIL_SIZE, &st);
                        h_eglGetConfigAttrib(dpy, cfgs[i], EGL_SAMPLES, &sa);
                        if (r != 8 || al != want_al || dp != d[0] || st != d[1] || sa != sm) continue;
                        fmts.push_back({ al, d[0], d[1], sm, dbl != 0, cfgs[i] });
                        break;
                    }
                }
}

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

static bool gl_ctx_has_win32_mem_ext();
static inline bool is_win32_mem_enum(GLenum pname) { return pname == 0x9599 /* GL_DEVICE_LUID_EXT */ || pname == 0x959A /* GL_DEVICE_NODE_MASK_EXT */; }
static void wrap_glGetIntegerv(GLenum pname, GLint *p) { __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) && !gl_ctx_has_win32_mem_ext() ? 0 : pname, p); }
static void wrap_glGetInteger64v(GLenum pname, int64_t *p) { __atomic_load_n(&real_glGetInteger64v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) && !gl_ctx_has_win32_mem_ext() ? 0 : pname, p); }
static void wrap_glGetBooleanv(GLenum pname, GLboolean *p) { __atomic_load_n(&real_glGetBooleanv, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) && !gl_ctx_has_win32_mem_ext() ? 0 : pname, p); }
static void wrap_glGetFloatv(GLenum pname, GLfloat *p) { __atomic_load_n(&real_glGetFloatv, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) && !gl_ctx_has_win32_mem_ext() ? 0 : pname, p); }
static void wrap_glGetDoublev(GLenum pname, GLdouble *p) { __atomic_load_n(&real_glGetDoublev, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) && !gl_ctx_has_win32_mem_ext() ? 0 : pname, p); }
static void wrap_glGetUnsignedBytevEXT(GLenum pname, GLubyte *p) { __atomic_load_n(&real_glGetUnsignedBytevEXT, __ATOMIC_ACQUIRE)(is_win32_mem_enum(pname) && !gl_ctx_has_win32_mem_ext() ? 0 : pname, p); }
static void wrap_glGetIntegeri_v(GLenum target, GLuint index, GLint *p) { __atomic_load_n(&real_glGetIntegeri_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) && !gl_ctx_has_win32_mem_ext() ? 0 : target, index, p); }
static void wrap_glGetInteger64i_v(GLenum target, GLuint index, int64_t *p) { __atomic_load_n(&real_glGetInteger64i_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) && !gl_ctx_has_win32_mem_ext() ? 0 : target, index, p); }
static void wrap_glGetBooleani_v(GLenum target, GLuint index, GLboolean *p) { __atomic_load_n(&real_glGetBooleani_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) && !gl_ctx_has_win32_mem_ext() ? 0 : target, index, p); }
static void wrap_glGetFloati_v(GLenum target, GLuint index, GLfloat *p) { __atomic_load_n(&real_glGetFloati_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) && !gl_ctx_has_win32_mem_ext() ? 0 : target, index, p); }
static void wrap_glGetDoublei_v(GLenum target, GLuint index, GLdouble *p) { __atomic_load_n(&real_glGetDoublei_v, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) && !gl_ctx_has_win32_mem_ext() ? 0 : target, index, p); }
static void wrap_glGetUnsignedBytei_vEXT(GLenum target, GLuint index, GLubyte *p) { __atomic_load_n(&real_glGetUnsignedBytei_vEXT, __ATOMIC_ACQUIRE)(is_win32_mem_enum(target) && !gl_ctx_has_win32_mem_ext() ? 0 : target, index, p); }

static void *wrap_gl_win32_get(const char *name, void *p)
{
    if (!p) return nullptr;
    /* Guard GL_DEVICE_NODE_MASK_EXT / GL_DEVICE_LUID_EXT: Mesa's st_Get*v dereferences a NULL
     * pipe_screen->get_device_node_mask pointer on drivers without GL_EXT_memory_object_win32. */
    if (!strcmp(name, "glGetIntegerv")) { __atomic_store_n(&real_glGetIntegerv, (decltype(real_glGetIntegerv))p, __ATOMIC_RELEASE); return (void *)wrap_glGetIntegerv; }
    if (!strcmp(name, "glGetInteger64v")) { __atomic_store_n(&real_glGetInteger64v, (decltype(real_glGetInteger64v))p, __ATOMIC_RELEASE); return (void *)wrap_glGetInteger64v; }
    if (!strcmp(name, "glGetBooleanv")) { __atomic_store_n(&real_glGetBooleanv, (decltype(real_glGetBooleanv))p, __ATOMIC_RELEASE); return (void *)wrap_glGetBooleanv; }
    if (!strcmp(name, "glGetFloatv")) { __atomic_store_n(&real_glGetFloatv, (decltype(real_glGetFloatv))p, __ATOMIC_RELEASE); return (void *)wrap_glGetFloatv; }
    if (!strcmp(name, "glGetDoublev")) { __atomic_store_n(&real_glGetDoublev, (decltype(real_glGetDoublev))p, __ATOMIC_RELEASE); return (void *)wrap_glGetDoublev; }
    if (!strcmp(name, "glGetUnsignedBytevEXT")) { __atomic_store_n(&real_glGetUnsignedBytevEXT, (decltype(real_glGetUnsignedBytevEXT))p, __ATOMIC_RELEASE); return (void *)wrap_glGetUnsignedBytevEXT; }
    if (!strcmp(name, "glGetIntegeri_v")) { __atomic_store_n(&real_glGetIntegeri_v, (decltype(real_glGetIntegeri_v))p, __ATOMIC_RELEASE); return (void *)wrap_glGetIntegeri_v; }
    if (!strcmp(name, "glGetInteger64i_v")) { __atomic_store_n(&real_glGetInteger64i_v, (decltype(real_glGetInteger64i_v))p, __ATOMIC_RELEASE); return (void *)wrap_glGetInteger64i_v; }
    if (!strcmp(name, "glGetBooleani_v")) { __atomic_store_n(&real_glGetBooleani_v, (decltype(real_glGetBooleani_v))p, __ATOMIC_RELEASE); return (void *)wrap_glGetBooleani_v; }
    if (!strcmp(name, "glGetFloati_v")) { __atomic_store_n(&real_glGetFloati_v, (decltype(real_glGetFloati_v))p, __ATOMIC_RELEASE); return (void *)wrap_glGetFloati_v; }
    if (!strcmp(name, "glGetDoublei_v")) { __atomic_store_n(&real_glGetDoublei_v, (decltype(real_glGetDoublei_v))p, __ATOMIC_RELEASE); return (void *)wrap_glGetDoublei_v; }
    if (!strcmp(name, "glGetUnsignedBytei_vEXT")) { __atomic_store_n(&real_glGetUnsignedBytei_vEXT, (decltype(real_glGetUnsignedBytei_vEXT))p, __ATOMIC_RELEASE); return (void *)wrap_glGetUnsignedBytei_vEXT; }
    return p;
}

extern "C" void tt_nostop_refresh(void);
static void gl_init()
{
    /* (Mesa's allow_glsl_extension_directive_midshader: set by main() before any thread, process.cpp) */
    name_for_drivers();
    void *egl = dlopen("libEGL.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!egl) { TT_FIXME("OpenGL: libEGL.so.1 not found (%s)\n", dlerror()); return; }
#define X(n) h_##n = (decltype(h_##n))dlsym(egl, #n);
    EGL_FUNCS(X)
#undef X
    if (!h_eglGetPlatformDisplay || !h_eglInitialize) { TT_FIXME("OpenGL: libEGL lacks EGL 1.5\n"); return; }
    void *wl = tt_wl_available() ? tt_wl_display() : NULL;
    if (wl) {
        void *we = dlopen("libwayland-egl.so.1", RTLD_NOW | RTLD_LOCAL);
        if (we) {
            h_wl_egl_window_create = (decltype(h_wl_egl_window_create))dlsym(we, "wl_egl_window_create");
            h_wl_egl_window_destroy = (decltype(h_wl_egl_window_destroy))dlsym(we, "wl_egl_window_destroy");
            h_wl_egl_window_resize = (decltype(h_wl_egl_window_resize))dlsym(we, "wl_egl_window_resize");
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
    has_no_error = ext && strstr(ext, "EGL_KHR_create_context_no_error");
    h_eglBindAPI(EGL_OPENGL_API);
    build_formats();
    if (fmts.empty()) { TT_FIXME("OpenGL: no usable EGL configs\n"); return; }
    void *libgl = dlopen("libOpenGL.so.0", RTLD_NOW | RTLD_LOCAL);
    tt_nostop_refresh();
    for (const gl_func &f : gl_funcs) {
        void *p = libgl ? dlsym(libgl, f.name) : NULL;
        if (!p) p = (void *)h_eglGetProcAddress(f.name);
        if (p) *f.host = wrap_gl_win32_get(f.name, p);
    }
    TT_TRACE("OpenGL: EGL %d.%d on %s, %zu pixel formats, vendor %s\n", maj, min, gl_wayland ? "Wayland" : "surfaceless",
             fmts.size(), h_eglQueryString(dpy, EGL_VENDOR));
    pthread_condattr_t ca; pthread_condattr_init(&ca);
    pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
    pthread_cond_init(&gl_cond, &ca);
    pthread_condattr_destroy(&ca);
    gl_ok = true;
}
static bool gl_ready() { pthread_once(&gl_once, gl_init); return gl_ok; }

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
struct glctx {
    uint32_t magic;
    EGLContext ctx;
    std::vector<EGLint> attrs;
    EGLenum api;
    int fmt;
    glctx *share;
    bool used;
    pid_t owner;   /* thread it is current on, 0: none */
    int8_t win32_mem_ext = -1;   /* cached GL_EXT_memory_object_win32 check (-1 unchecked, 0 absent, 1 present) */
    uintptr_t dbg_id = 0;
};
static const uint32_t CTX_MAGIC = 0x4c474c57;
struct glsurf {   /* never freed: a pending frame callback may still increment frame_seq */
    HWND hwnd = nullptr; int fmt = 0;
    EGLSurface surf = EGL_NO_SURFACE;
    EGLContext swap_ctx = EGL_NO_CONTEXT;   /* lazily created for unbound / cross-surface SwapBuffers */
    pthread_mutex_t swap_bind_lock = PTHREAD_MUTEX_INITIALIZER;
    struct wl_egl_window *ew = nullptr;
    struct tt_wl_window *ww = nullptr;
    struct tt_wl_child *wl_child = nullptr;
    void *wls = nullptr;
    void *detached_wls = nullptr;
    bool wayland = false;
    bool dead = false;
    uint32_t refs = 1;
    uint32_t in_swap = 0;
    uint32_t destroy_waiters = 0;
    int w = 0, h = 0;
    uint32_t frame_seq = 0;
    uint32_t frame_wait_seq = 0;
    bool frame_pending = false;
    bool preconfig_swapped = false;
    int interval = 1;
    bool interval_applied = false;
};
static std::unordered_map<HWND, glsurf *> surfaces;

static __attribute__((noinline)) void gl_log_capped(unsigned *cnt, const char *fmt, ...)
{
    if (__atomic_load_n(cnt, __ATOMIC_RELAXED) >= 16) return;
    unsigned k = __atomic_add_fetch(cnt, 1, __ATOMIC_RELAXED);
    if (k > 16) return;
    char buf[256];
    va_list ap; va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    tt_log("OpenGL: %s%s\n", buf, k == 16 ? " (no more logged)" : "");
}

/* gl_lock held */
static void glsurf_ref_locked(glsurf *s) { if (s) s->refs++; }
static void glsurf_unref_locked(glsurf *s)
{
    if (!s || --s->refs > 0) return;
    if (s->swap_ctx != EGL_NO_CONTEXT) { h_eglDestroyContext(dpy, s->swap_ctx); s->swap_ctx = EGL_NO_CONTEXT; }
    if (s->surf != EGL_NO_SURFACE) { h_eglDestroySurface(dpy, s->surf); s->surf = EGL_NO_SURFACE; }
    if (s->ew) { h_wl_egl_window_destroy(s->ew); s->ew = nullptr; }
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
    /* keep s itself allocated so any late Wayland frame callback can safely increment frame_seq */
}

static __thread glctx *cur_ctx;
static bool gl_ctx_has_ext(const char *tok)
{
    if (!cur_ctx || !tok) return false;
    bool has = false;
    auto get_str = __atomic_load_n(&p_glGetString, __ATOMIC_ACQUIRE);
    auto get_stri = __atomic_load_n(&p_glGetStringi, __ATOMIC_ACQUIRE);
    auto get_iv = __atomic_load_n(&real_glGetIntegerv, __ATOMIC_ACQUIRE);
    int major = 0;
    if (get_str && (void *)get_str != (void *)gl_noop) {
        const char *ver = (const char *)get_str(0x1F02 /* GL_VERSION */);
        if (ver) {
            while (*ver && (*ver < '0' || *ver > '9')) ver++;
            major = atoi(ver);
        }
    }
    if (major >= 3 && get_stri && (void *)get_stri != (void *)gl_noop && get_iv) {
        /* GL 3.0+ (including 3.2+ Core Profile): glGetString(GL_EXTENSIONS) would set GL_INVALID_ENUM. */
        GLint num_ext = 0;
        get_iv(0x821D /* GL_NUM_EXTENSIONS */, &num_ext);
        for (GLint i = 0; i < num_ext; i++) {
            const char *e = (const char *)get_stri(0x1F03 /* GL_EXTENSIONS */, (GLuint)i);
            if (e && !strcmp(e, tok)) { has = true; break; }
        }
    } else if (get_str && (void *)get_str != (void *)gl_noop) {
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
static bool gl_ctx_has_win32_mem_ext()
{
    if (!cur_ctx) return false;
    if (cur_ctx->win32_mem_ext >= 0) return cur_ctx->win32_mem_ext != 0;
    bool has = gl_ctx_has_ext("GL_EXT_memory_object_win32");
    cur_ctx->win32_mem_ext = has ? 1 : 0;
    return has;
}
static __thread HDC cur_dc, cur_rdc;
static __thread glsurf *cur_draw, *cur_read;

static std::unordered_map<void *, glctx *> contexts;   /* live HGLRCs (a stale handle never touches freed memory) */

static tt_window *top_level(tt_window *w)
{
    for (int i = 0; w && !w->wl && w->parent && i < 64; i++) w = tt_window_get(w->parent);
    return w;
}
static void client_size(HWND hwnd, int *cw, int *ch)
{
    tt_window *w = tt_window_get(hwnd);
    *cw = w ? w->client.right - w->client.left : 1; *ch = w ? w->client.bottom - w->client.top : 1;
    if (*cw < 1) *cw = 1;
    if (*ch < 1) *ch = 1;
}
static EGLSurface make_pbuffer(const pixfmt &f, int w, int h)
{
    EGLint a[] = { EGL_WIDTH, w, EGL_HEIGHT, h, EGL_NONE, EGL_NONE, EGL_NONE };
    if (has_colorspace) { a[4] = EGL_GL_COLORSPACE_KHR; a[5] = EGL_GL_COLORSPACE_SRGB_KHR; }
    EGLSurface s = h_eglCreatePbufferSurface(dpy, f.cfg, a);
    if (s == EGL_NO_SURFACE && has_colorspace) { a[4] = EGL_NONE; s = h_eglCreatePbufferSurface(dpy, f.cfg, a); }
    return s;
}
/* the surface of a window (gl_lock held) */
static glsurf *surface_for(HWND hwnd, DWORD *err)
{
    auto it = surfaces.find(hwnd);
    if (it != surfaces.end() && it->second->surf != EGL_NO_SURFACE) return it->second;
    auto wf = win_format.find(hwnd);
    if (wf == win_format.end()) { *err = ERROR_INVALID_PIXEL_FORMAT; return nullptr; }
    const pixfmt &f = fmts[wf->second - 1];
    glsurf *s = it != surfaces.end() ? it->second : new glsurf();
    s->hwnd = hwnd; s->fmt = wf->second; s->interval_applied = false;
    client_size(hwnd, &s->w, &s->h);
    tt_window *w = tt_window_get(hwnd);
    tt_window *top = top_level(w);
    if (gl_wayland && top && top->wl) {
        void *display = NULL;
        bool is_child = w && w != top;
        struct tt_wl_child *ch = is_child ? tt_wl_child_create(top->wl, hwnd, &display) : nullptr;
        void *wls = is_child ? tt_wl_child_surface(ch) : tt_wl_content_surface(top->wl, &display);
        if (wls) {
            s->ww = top->wl;
            s->wl_child = ch;
            s->wls = is_child ? nullptr : wls;
            s->ew = h_wl_egl_window_create(wls, s->w, s->h);
            EGLAttrib a[] = { EGL_GL_COLORSPACE_KHR, EGL_GL_COLORSPACE_SRGB_KHR, EGL_NONE };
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
            } else s->wayland = true;
        } else if (ch) tt_wl_child_destroy(ch);
    } else if (!gl_wayland) s->surf = make_pbuffer(f, s->w, s->h);
    if (s->surf == EGL_NO_SURFACE) {
        static unsigned nlog;
        if (__builtin_expect(tt_debug, 0)) gl_log_capped(&nlog, "surface_for(%p) failed: EGL error %#x (wayland=%d top=%p)", hwnd, h_eglGetError(), (int)gl_wayland, top);
        TT_FIXME("OpenGL: no surface for window %p (EGL error %#x)\n", hwnd, h_eglGetError());
        if (it == surfaces.end()) delete s;
        *err = ERROR_INVALID_PIXEL_FORMAT;
        return nullptr;
    }
    if (it == surfaces.end()) surfaces[hwnd] = s;
    return s;
}
/* gl_lock held: sync a child GL subsurface's parent (reparenting), position, and visibility.
 * Returns true if the child (and every ancestor up to its toplevel) is currently visible. */
static bool sync_child_locked(glsurf *s)
{
    if (!s || !s->wl_child || !s->hwnd) return false;
    tt_window *w = tt_window_get(s->hwnd);
    tt_window *top = top_level(w);
    struct tt_wl_window *nww = (w && top && top->wl) ? top->wl : nullptr;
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
    s->w = w; s->h = h;
    if (s->wayland) { if (s->ew) h_wl_egl_window_resize(s->ew, w, h, 0, 0); return false; }
    EGLSurface n = make_pbuffer(fmts[s->fmt - 1], w, h);
    if (n == EGL_NO_SURFACE) return false;
    h_eglDestroySurface(dpy, s->surf);   /* deferred by EGL while current */
    s->surf = n;
    return true;
}
static EGLSurface egl_surf(glsurf *s) { return s ? s->surf : EGL_NO_SURFACE; }

/* drop the calling thread's current context and surfaces (gl_lock held) */
static void release_current_locked()
{
    if (cur_ctx) {
        h_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        cur_ctx->owner = 0;
    }
    glsurf *od = cur_draw, *or_ = cur_read;
    cur_ctx = nullptr; cur_dc = cur_rdc = nullptr; cur_draw = cur_read = nullptr;
    glsurf_unref_locked(od);
    glsurf_unref_locked(or_);
}
/* process.cpp: the calling thread ends (before its handle is signalled). Its current context is released, as
 * opengl32 does at thread detach (bug: the context stayed owned by the dead thread id: wglDeleteContext and
 * wglMakeCurrent elsewhere failed with ERROR_BUSY for good). No SetLastError: the TEB may be going. */
void tt_gl_thread_exit(void)
{
    if (!cur_ctx) return;
    pthread_mutex_lock(&gl_lock);
    release_current_locked();
    pthread_mutex_unlock(&gl_lock);
}
static bool make_current(HDC draw_dc, HDC read_dc, void *h)
{
    if (!h) {   /* release */
        if (cur_ctx) h_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
        pthread_mutex_lock(&gl_lock);
        if (cur_ctx) cur_ctx->owner = 0;
        glsurf *od = cur_draw, *or_ = cur_read;
        cur_ctx = nullptr; cur_dc = cur_rdc = nullptr; cur_draw = cur_read = nullptr;
        glsurf_unref_locked(od);
        glsurf_unref_locked(or_);
        pthread_mutex_unlock(&gl_lock);
        return true;
    }
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
    /* Resolve HWNDs before acquiring gl_lock (avoids gl_lock -> GDI_LOCK inversion). */
    HWND dw = tt_gdi_dc_window(draw_dc), rw = tt_gdi_dc_window(read_dc);
    pid_t me = (pid_t)syscall(SYS_gettid);
    pthread_mutex_lock(&gl_lock);
    auto cit = contexts.find(h);
    if (cit == contexts.end()) { pthread_mutex_unlock(&gl_lock); tt_set_last_error(ERROR_INVALID_HANDLE); return false; }
    glctx *c = cit->second;
    /* from here an error leaves no context current (MSDN wglMakeCurrent; bug: the previous one stayed) */
    auto clear_cur_locked = [&]() {
        if (cur_ctx) cur_ctx->owner = 0;
        glsurf *od = cur_draw, *or_ = cur_read;
        cur_ctx = nullptr; cur_dc = cur_rdc = nullptr; cur_draw = cur_read = nullptr;
        glsurf_unref_locked(od);
        glsurf_unref_locked(or_);
    };
    auto unbind_and_clear = [&]() {
        /* Keep cur_ctx->owner == me and cur_draw/cur_read pinned across eglMakeCurrent. */
        bool had = (cur_ctx != nullptr);
        pthread_mutex_unlock(&gl_lock);
        if (had) {
            h_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
            pthread_mutex_lock(&gl_lock);
            clear_cur_locked();
            pthread_mutex_unlock(&gl_lock);
        }
    };
    DWORD err = ERROR_BUSY_;
    if (c->owner && c->owner != me) {
        unbind_and_clear();
        tt_set_last_error(err);
        return false;
    }
    err = ERROR_INVALID_HANDLE;
    glsurf *ds = dw ? surface_for(dw, &err) : nullptr, *rs = rw == dw ? ds : rw ? surface_for(rw, &err) : nullptr;
    if (!ds || !rs) {
        unbind_and_clear();
        tt_set_last_error(err);
        return false;
    }
    track_size(ds);
    if (rs != ds) track_size(rs);
    /* Pin surfaces and reserve context ownership under gl_lock, then run eglMakeCurrent outside gl_lock. */
    glsurf_ref_locked(ds);
    glsurf_ref_locked(rs);
    pid_t prev_owner = c->owner;
    c->owner = me;
    EGLenum api = c->api;
    EGLContext ectx = c->ctx;
    EGLSurface dsurf = egl_surf(ds), rsurf = egl_surf(rs);
    bool need_interval = ds->wayland && !ds->interval_applied;
    pthread_mutex_unlock(&gl_lock);

    h_eglBindAPI(api);
    bool ok = h_eglMakeCurrent(dpy, dsurf, rsurf, ectx) != 0;
    if (ok && need_interval) h_eglSwapInterval(dpy, 0);
    EGLint e = ok ? 0 : h_eglGetError();

    pthread_mutex_lock(&gl_lock);
    if (ok) {
        if (need_interval) ds->interval_applied = true;
        glsurf *od = cur_draw, *or_ = cur_read;
        if (cur_ctx && cur_ctx != c) cur_ctx->owner = 0;
        c->used = true;
        cur_ctx = c; cur_dc = draw_dc; cur_rdc = read_dc; cur_draw = ds; cur_read = rs;
        glsurf_unref_locked(od);
        glsurf_unref_locked(or_);
        pthread_mutex_unlock(&gl_lock);
        return true;
    }
    if (cur_ctx != c) c->owner = prev_owner;
    glsurf_unref_locked(ds);
    glsurf_unref_locked(rs);
    unbind_and_clear();
    static unsigned nlog;
    if (__builtin_expect(tt_debug, 0)) gl_log_capped(&nlog, "eglMakeCurrent(ctx=%p, draw=%p, read=%p) failed: %#x", h, dw, rw, e);
    tt_set_last_error(ERROR_INVALID_OPERATION_);
    return false;
}

static bool wait_frame_seq(glsurf *s, struct tt_wl_window *ww, uint32_t prev_seq)
{
    /* at most ~100 ms: an invisible or minimised window gets no frame callbacks */
    bool have_end = false;
    struct timespec end = {};
    while (__atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE) == prev_seq) {
        if (__atomic_load_n(&s->dead, __ATOMIC_ACQUIRE) || !tt_wl_is_shown(ww)) return false;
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
            if (diff <= 0) return false;
            ns = (long)diff;
        }
        struct timespec rel = { ns / 1000000000L, ns % 1000000000L };
        syscall(SYS_futex, &s->frame_seq, FUTEX_WAIT_PRIVATE, prev_seq, &rel, NULL, 0);
    }
    return true;
}

/* Windows SwapBuffers(HDC) does not require a current GL context (e.g. CEF3 ScopedGLContext calling
 * wglMakeCurrent(NULL, NULL) before SwapBuffers) nor cur_draw == s, whereas Mesa eglSwapBuffers fails
 * with EGL_BAD_SURFACE (0x300d) unless surf == ctx->DrawSurface on the calling thread.
 * Fast path: cur_ctx && cur_draw == s calls h_eglSwapBuffers directly (zero overhead).
 * Slow path: temporarily bind a lazy per-surface helper context, swap, and restore the thread's
 * previous EGL binding without touching WGL TLS state. Lock order: swap_bind_lock -> gl_lock. */
static BOOL egl_swap_surface(glsurf *s, EGLSurface surf, HWND hw)
{
    if (cur_ctx && cur_draw == s) {
        BOOL ok = h_eglSwapBuffers(dpy, surf);
        if (!ok && __builtin_expect(tt_debug, 0)) {
            static unsigned nerr;
            gl_log_capped(&nerr, "eglSwapBuffers(%p) failed: %#x", hw, h_eglGetError());
        }
        return ok;
    }
    pthread_mutex_lock(&s->swap_bind_lock);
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
    bool need_iv = s->wayland && !s->interval_applied;
    pthread_mutex_unlock(&gl_lock);

    BOOL ok = FALSE;
    if (sctx != EGL_NO_CONTEXT) {
        EGLenum prev_api = h_eglQueryAPI ? h_eglQueryAPI() : (cur_ctx ? cur_ctx->api : EGL_OPENGL_API);
        if (prev_api != EGL_OPENGL_API) h_eglBindAPI(EGL_OPENGL_API);
        if (h_eglMakeCurrent(dpy, surf, surf, sctx)) {
            if (need_iv) {
                h_eglSwapInterval(dpy, 0);
                pthread_mutex_lock(&gl_lock);
                s->interval_applied = true;
                pthread_mutex_unlock(&gl_lock);
            }
            ok = h_eglSwapBuffers(dpy, surf);
            if (!ok && __builtin_expect(tt_debug, 0)) {
                static unsigned nerr;
                gl_log_capped(&nerr, "eglSwapBuffers(%p, unbound) failed: %#x", hw, h_eglGetError());
            }
            if (cur_ctx) {
                pthread_mutex_lock(&gl_lock);
                EGLSurface pds = egl_surf(cur_draw), prs = egl_surf(cur_read);
                EGLContext pctx = cur_ctx->ctx;
                EGLenum papi = cur_ctx->api;
                pthread_mutex_unlock(&gl_lock);
                h_eglBindAPI(papi);
                h_eglMakeCurrent(dpy, pds, prs, pctx);
            } else {
                h_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
                if (prev_api != EGL_OPENGL_API && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
            }
        } else {
            EGLint err = h_eglGetError();
            if (prev_api != EGL_OPENGL_API && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
            /* shortcut: no hand-over of the swap to the thread that has the surface current; the frame is dropped
             * (said once, as it was silent). Upgrade when a program needs SwapBuffers from a non-rendering thread. */
            if (err == 0x3002 /* EGL_BAD_ACCESS */) TT_FIXME("OpenGL: SwapBuffers(%p) from a thread other than the one with the window's context current: frame dropped\n", hw);
            if (__builtin_expect(tt_debug, 0)) {
                static unsigned nerr;
                gl_log_capped(&nerr, "eglSwapBuffers(%p) temp eglMakeCurrent failed: %#x", hw, err);
            }
        }
    }
    pthread_mutex_unlock(&s->swap_bind_lock);
    return ok;
}

static BOOL swap_buffers(HDC dc)
{
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return FALSE; }
    HWND hw = tt_gdi_dc_window(dc);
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
    bool wayland = s->wayland;
    struct tt_wl_window *ww = s->ww;
    EGLSurface surf = s->surf;
    int interval = s->interval;
    if (!wayland) {
        pthread_mutex_unlock(&gl_lock);
        if (p_glFlush && cur_ctx) p_glFlush();
        pthread_mutex_lock(&gl_lock);
        bool rebind = !s->dead && track_size(s) && cur_draw == s && cur_ctx;
        EGLenum api = rebind ? cur_ctx->api : 0;
        EGLContext ectx = rebind ? cur_ctx->ctx : EGL_NO_CONTEXT;
        EGLSurface dsurf = rebind ? egl_surf(cur_draw) : EGL_NO_SURFACE;
        EGLSurface rsurf = rebind ? egl_surf(cur_read) : EGL_NO_SURFACE;
        glsurf *cd = rebind ? cur_draw : nullptr, *cr = rebind ? cur_read : nullptr;
        if (rebind) { glsurf_ref_locked(cd); glsurf_ref_locked(cr); }
        glsurf_unref_locked(s);
        pthread_mutex_unlock(&gl_lock);
        if (rebind) {
            h_eglBindAPI(api);
            h_eglMakeCurrent(dpy, dsurf, rsurf, ectx);
            pthread_mutex_lock(&gl_lock);
            glsurf_unref_locked(cd);
            glsurf_unref_locked(cr);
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
        shown_st = child_vis ? tt_wl_shown_state(ww) : 0;
    } else {
        shown_st = tt_wl_shown_state(ww);   /* lock order: gl_lock -> tt_wl_lock */
    }
    if (shown_st == 0) {
        s->frame_pending = false;
        s->preconfig_swapped = false;
        track_size(s);
        glsurf_unref_locked(s);
        pthread_mutex_unlock(&gl_lock);
        if (p_glFlush && cur_ctx) p_glFlush();
        static unsigned nskip;
        if (__builtin_expect(tt_debug, 0)) gl_log_capped(&nskip, "SwapBuffers(%p): skipping hidden window", hw);
        return TRUE;
    }
    if (shown_st == 1) {
        s->frame_pending = false;
        if (!s->preconfig_swapped) {
            s->preconfig_swapped = true;
            s->in_swap++;
            pthread_mutex_unlock(&gl_lock);
            BOOL ok = egl_swap_surface(s, surf, hw);
            if (ok) tt_milestone(TT_MS_FRAME_GL, "frame (OpenGL)");
            pthread_mutex_lock(&gl_lock);
            if (--s->in_swap == 0 && s->destroy_waiters > 0) pthread_cond_broadcast(&gl_cond);
            track_size(s);
            glsurf_unref_locked(s);
            pthread_mutex_unlock(&gl_lock);
            if (!ok) tt_set_last_error(ERROR_INVALID_HANDLE);
            return ok;
        }
        track_size(s);
        glsurf_unref_locked(s);
        pthread_mutex_unlock(&gl_lock);
        if (p_glFlush && cur_ctx) p_glFlush();
        return TRUE;
    }
    s->preconfig_swapped = false;
    bool do_wait = s->frame_pending;
    uint32_t wait_seq = s->frame_wait_seq;
    s->frame_pending = false;
    bool need_wait = do_wait && (interval >= 2 || __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE) == wait_seq);
    if (!need_wait) {
        /* Fast path (interval == 0, first frame, or interval == 1 whose vblank already fired):
         * arm next frame callback and mark in_swap in this same lock hold -> 2 gl_lock holds total. */
        if (interval > 0) {
            uint32_t fseq = __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE);
            bool armed = s->wl_child ? tt_wl_child_frame(s->wl_child, &s->frame_seq) : tt_wl_content_frame(ww, &s->frame_seq, s->wls);
            s->frame_wait_seq = fseq;
            s->frame_pending = armed;
        }
        s->in_swap++;
        pthread_mutex_unlock(&gl_lock);
    } else {
        pthread_mutex_unlock(&gl_lock);
        bool fired = wait_frame_seq(s, ww, wait_seq);
        /* For wglSwapIntervalEXT(n >= 2), wait the remaining (interval - 1) vblanks on the toplevel surface */
        if (fired && interval >= 2) {
            int extra = interval > 60 ? 59 : interval - 1;
            for (int k = 0; k < extra && !__atomic_load_n(&s->dead, __ATOMIC_ACQUIRE) && tt_wl_is_shown(ww); k++) {
                uint32_t prev = __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE);
                if (!tt_wl_toplevel_frame(ww, &s->frame_seq)) break;
                if (!wait_frame_seq(s, ww, prev)) break;
            }
        }
        pthread_mutex_lock(&gl_lock);
        if (s->dead) {
            glsurf_unref_locked(s);
            pthread_mutex_unlock(&gl_lock);
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
        if (s->wl_child) {
            bool vis = sync_child_locked(s);
            ww = s->ww;
            if (!vis || tt_wl_shown_state(ww) == 0) {
                track_size(s);
                glsurf_unref_locked(s);
                pthread_mutex_unlock(&gl_lock);
                if (p_glFlush && cur_ctx) p_glFlush();
                return TRUE;
            }
        }
        if (interval > 0) {
            uint32_t fseq = __atomic_load_n(&s->frame_seq, __ATOMIC_ACQUIRE);
            bool armed = s->wl_child ? tt_wl_child_frame(s->wl_child, &s->frame_seq) : tt_wl_content_frame(ww, &s->frame_seq, s->wls);
            s->frame_wait_seq = fseq;
            s->frame_pending = armed;
        }
        s->in_swap++;
        pthread_mutex_unlock(&gl_lock);
    }
    BOOL ok = egl_swap_surface(s, surf, hw);
    if (ok) tt_milestone(TT_MS_FRAME_GL, "frame (OpenGL)");
    pthread_mutex_lock(&gl_lock);
    if (--s->in_swap == 0 && s->destroy_waiters > 0) pthread_cond_broadcast(&gl_cond);
    track_size(s);   /* the next frame gets the new size */
    glsurf_unref_locked(s);
    pthread_mutex_unlock(&gl_lock);
    if (!ok) tt_set_last_error(ERROR_INVALID_HANDLE);
    return ok;
}

/* user32 DestroyWindow; keep_format: the window lives on without its Wayland surface (re-parented into another
 * process's window, review 107 M4): its EGL surface goes, its pixel format stays */
void tt_gl_window_destroyed(HWND hwnd, bool keep_format)
{
    if (!gl_ok) return;
    pthread_mutex_lock(&gl_lock);
    if (!keep_format) win_format.erase(hwnd);
    auto it = surfaces.find(hwnd);
    if (it != surfaces.end()) {
        glsurf *s = it->second;
        __atomic_store_n(&s->dead, true, __ATOMIC_RELEASE);
        s->hwnd = nullptr;
        surfaces.erase(it);
        /* wake any thread waiting in wait_frame_seq */
        __atomic_add_fetch(&s->frame_seq, 1, __ATOMIC_RELEASE);
        syscall(SYS_futex, &s->frame_seq, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
        /* Wait briefly for any actively running h_eglSwapBuffers() to return before tearing down
         * wl_subsurface / wl_surface, so a concurrent subsurface commit never races compositor destroy. */
        if (s->in_swap > 0) {
            s->destroy_waiters++;
            struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
            ts.tv_nsec += 200000000L;
            if (ts.tv_nsec >= 1000000000L) { ts.tv_sec++; ts.tv_nsec -= 1000000000L; }
            while (s->in_swap > 0)
                if (pthread_cond_clockwait(&gl_cond, &gl_lock, CLOCK_MONOTONIC, &ts) == ETIMEDOUT) break;
            s->destroy_waiters--;
        }
        if (cur_draw == s || cur_read == s) {
            h_eglMakeCurrent(dpy, EGL_NO_SURFACE, EGL_NO_SURFACE, cur_ctx ? cur_ctx->ctx : EGL_NO_CONTEXT);
            glsurf *od = cur_draw, *or_ = cur_read;
            cur_draw = cur_read = nullptr;
            glsurf_unref_locked(od);
            glsurf_unref_locked(or_);
        }
        /* If another thread still holds a reference (in-flight SwapBuffers or cur_draw/cur_read),
         * detach the wl_surface before tt_wl_destroy() runs so Mesa's EGLSurface/wl_egl_window
         * never dereferences a freed wl_surface. */
        if (s->refs > 1 && s->wayland && !s->detached_wls) {
            if (s->wl_child) {
                struct tt_wl_child *ch = s->wl_child;
                s->wl_child = nullptr;
                s->detached_wls = tt_wl_child_detach(ch);
            } else if (s->ww) {
                s->detached_wls = tt_wl_detach_content_surface(s->ww, s->wls);
                s->wls = nullptr;
            }
        }
        glsurf_unref_locked(s);   /* drop surfaces-map ref; EGLSurface/wl_egl_window/wl_surface go once refs hit 0 */
    }
    pthread_mutex_unlock(&gl_lock);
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
    p->dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_SUPPORT_COMPOSITION | (f.dbl ? PFD_DOUBLEBUFFER | PFD_SWAP_EXCHANGE : 0);
    p->iPixelType = 0;   /* PFD_TYPE_RGBA */
    p->cColorBits = 32; p->cRedBits = 8; p->cRedShift = 16; p->cGreenBits = 8; p->cGreenShift = 8; p->cBlueBits = 8;
    p->cAlphaBits = (BYTE)f.alpha; p->cAlphaShift = f.alpha ? 24 : 0;
    p->cDepthBits = (BYTE)f.depth; p->cStencilBits = (BYTE)f.stencil;
}
static HWND format_window(HDC dc) { return tt_gdi_dc_window(dc); }

static bool valid_dc(HDC dc);
static WINAPI int tt_wglDescribePixelFormat(HDC dc, int i, UINT n, PFD *p)
{
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!gl_ready()) return 0;
    if (!p) return (int)fmts.size();
    if (i < 1 || i > (int)fmts.size() || n < sizeof(PFD)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    describe(i, p);
    return (int)fmts.size();
}
static WINAPI int tt_wglChoosePixelFormat(HDC dc, const PFD *want)
{
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }   /* as DescribePixelFormat (Win11 26100) */
    if (!gl_ready() || !want) return 0;
    int best = 0, best_score = 1 << 30;
    for (size_t i = 0; i < fmts.size(); i++) {
        const pixfmt &f = fmts[i];
        if (f.samples) continue;   /* ChoosePixelFormat never picks multisample formats */
        int score = 0;
        if (!(want->dwFlags & PFD_DOUBLEBUFFER_DONTCARE) && f.dbl != !!(want->dwFlags & PFD_DOUBLEBUFFER)) score += 10000;
        if (want->cAlphaBits) { if (f.alpha < want->cAlphaBits) score += 2000 + (want->cAlphaBits - f.alpha); else score += f.alpha - want->cAlphaBits; }
        else if (f.alpha) score += 10;   /* prefer opaque XRGB unless alpha was requested */
        if (!(want->dwFlags & PFD_DEPTH_DONTCARE) && want->cDepthBits) {
            if (f.depth < want->cDepthBits) score += 1000 + (want->cDepthBits - f.depth);
            else score += f.depth - want->cDepthBits;
        }
        if (want->cStencilBits) { if (f.stencil < want->cStencilBits) score += 2000; else score += f.stencil - want->cStencilBits; }
        if (score < best_score) { best_score = score; best = (int)i + 1; }
    }
    return best;
}
static WINAPI BOOL tt_wglSetPixelFormat(HDC dc, int i, const PFD *p)
{
    (void)p;
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return FALSE; }
    HWND w = format_window(dc);
    if (!w || i < 1 || i > (int)fmts.size()) { tt_set_last_error(w ? (DWORD)ERROR_INVALID_PARAMETER : (DWORD)ERROR_INVALID_HANDLE); return FALSE; }
    pthread_mutex_lock(&gl_lock);
    auto it = win_format.find(w);
    BOOL ok = it == win_format.end() || it->second == i;   /* a window's pixel format is set once */
    if (ok) win_format[w] = i;
    pthread_mutex_unlock(&gl_lock);
    if (!ok) tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT);
    return ok;
}
static WINAPI int tt_wglGetPixelFormat(HDC dc)
{
    HWND w = format_window(dc);
    if (!w) return 0;
    pthread_mutex_lock(&gl_lock);
    auto it = win_format.find(w);
    int r = it == win_format.end() ? 0 : it->second;
    pthread_mutex_unlock(&gl_lock);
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
    case WGL_COLOR_BITS_ARB: *v = 32; return true;
    case WGL_RED_BITS_ARB: case WGL_GREEN_BITS_ARB: case WGL_BLUE_BITS_ARB: *v = 8; return true;
    case WGL_ALPHA_BITS_ARB: *v = f.alpha; return true;
    case WGL_RED_SHIFT_ARB: *v = 16; return true;
    case WGL_GREEN_SHIFT_ARB: *v = 8; return true;
    case WGL_BLUE_SHIFT_ARB: *v = 0; return true;
    case WGL_ALPHA_SHIFT_ARB: *v = f.alpha ? 24 : 0; return true;
    case WGL_DEPTH_BITS_ARB: *v = f.depth; return true;
    case WGL_STENCIL_BITS_ARB: *v = f.stencil; return true;
    case WGL_SAMPLE_BUFFERS_ARB: *v = f.samples ? 1 : 0; return true;
    case WGL_SAMPLES_ARB: *v = f.samples; return true;
    case WGL_FRAMEBUFFER_SRGB_CAPABLE_ARB: *v = has_colorspace; return true;
    case WGL_COLORSPACE_EXT: *v = WGL_COLORSPACE_SRGB_EXT; return true;
    case WGL_DRAW_TO_BITMAP_ARB: case WGL_NEED_PALETTE_ARB: case WGL_NEED_SYSTEM_PALETTE_ARB: case WGL_SWAP_LAYER_BUFFERS_ARB:
    case WGL_NUMBER_OVERLAYS_ARB: case WGL_NUMBER_UNDERLAYS_ARB: case WGL_TRANSPARENT_ARB: case WGL_SHARE_DEPTH_ARB:
    case WGL_SHARE_STENCIL_ARB: case WGL_SHARE_ACCUM_ARB: case WGL_SUPPORT_GDI_ARB: case WGL_STEREO_ARB:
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
    if (!gl_ready() || !count) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<std::pair<int, int>> want;   /* attribute, value */
    for (const int *p = ia; p && p[0]; p += 2) want.push_back({ p[0], p[1] });
    for (const float *p = fa; p && p[0] != 0.0f; p += 2) want.push_back({ (int)p[0], (int)p[1] });
    std::vector<std::pair<int, int>> ok;   /* score, format */
    for (int fi = 1; fi <= (int)fmts.size(); fi++) {
        bool fits = true; int score = 0;
        for (auto [a, v] : want) {
            int have;
            if (!attrib_value(fi, a, &have)) continue;   /* unknown attributes do not restrict */
            switch (a) {   /* exact matches; everything else is a minimum */
            case WGL_DRAW_TO_WINDOW_ARB: case WGL_DRAW_TO_BITMAP_ARB: case WGL_SUPPORT_OPENGL_ARB: case WGL_SUPPORT_GDI_ARB:
            case WGL_DOUBLE_BUFFER_ARB: case WGL_STEREO_ARB: case WGL_PIXEL_TYPE_ARB: case WGL_ACCELERATION_ARB:
            case WGL_DRAW_TO_PBUFFER_ARB: case WGL_NEED_PALETTE_ARB: case WGL_TRANSPARENT_ARB:
                if (a == WGL_ACCELERATION_ARB && v != WGL_FULL_ACCELERATION_ARB) fits = false;
                else if (a != WGL_ACCELERATION_ARB && (have != 0) != (v != 0)) fits = false;
                break;
            case WGL_SWAP_METHOD_ARB: if (v != WGL_SWAP_UNDEFINED_ARB && have != v) fits = false; break;
            case WGL_COLORSPACE_EXT: break;
            case WGL_FRAMEBUFFER_SRGB_CAPABLE_ARB: if (v && !have) fits = false; break;
            default:
                if (have < v) fits = false;
                else score += (have - v) * (a == WGL_SAMPLES_ARB || a == WGL_SAMPLE_BUFFERS_ARB ? 100 : 1);
            }
        }
        if (fits) ok.push_back({ score, fi });
    }
    std::stable_sort(ok.begin(), ok.end(), [](auto &x, auto &y) {
        if (x.first != y.first) return x.first < y.first;
        const pixfmt &fx = fmts[x.second - 1], &fy = fmts[y.second - 1];
        if (fx.depth != fy.depth) return fx.depth < fy.depth;
        return fx.stencil < fy.stencil;
    });
    UINT n = 0;
    for (auto &[s, fi] : ok) { if (n >= max) break; if (out) out[n] = fi; n++; }
    *count = n;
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

static glctx *create_ctx(void *share_h, std::vector<EGLint> attrs, EGLenum api, int fmt, DWORD *err_out)
{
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
    EGLenum prev_api = h_eglQueryAPI ? h_eglQueryAPI() : (cur_ctx ? cur_ctx->api : EGL_OPENGL_API);
    if (prev_api != api) h_eglBindAPI(api);
    EGLConfig cfg = has_no_config ? EGL_NO_CONFIG_KHR : fmts[0].cfg;
    EGLContext e = h_eglCreateContext(dpy, cfg, share ? share->ctx : EGL_NO_CONTEXT, attrs.data());
    EGLint err = e == EGL_NO_CONTEXT ? h_eglGetError() : EGL_SUCCESS;
    if (prev_api != api && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
    if (e == EGL_NO_CONTEXT) {
        pthread_mutex_unlock(&gl_lock);
        static unsigned nlog;
        if (__builtin_expect(tt_debug, 0)) gl_log_capped(&nlog, "eglCreateContext(api=%#x, share=%p) failed: %#x", (unsigned)api, share_h, err);
        return nullptr;
    }
    glctx *c = new glctx();
    c->magic = CTX_MAGIC; c->ctx = e; c->attrs = std::move(attrs); c->api = api; c->fmt = fmt; c->share = share;
    c->dbg_id = alloc_dbg_id();
    contexts[c] = c;
    pthread_mutex_unlock(&gl_lock);
    return c;
}
static bool valid_dc(HDC dc)
{
    if (!dc) return false;
    typedef DWORD (WINAPI *got_t)(HANDLE);
    static void *slot_;
    auto fn = (got_t)tt_cached_builtin(&slot_, "gdi32", "GetObjectType");
    if (!fn) return true;
    DWORD t = fn(dc);
    return t == 3 /* OBJ_DC */ || t == 10 /* OBJ_MEMDC */;
}
static WINAPI void *tt_wglCreateContextAttribsARB(HDC dc, void *share_h, const int *a)
{
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return nullptr; }
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    int major = 1, minor = 0, flags = 0, profile = WGL_CONTEXT_CORE_PROFILE_BIT_ARB, reset = 0, no_error = 0;
    for (const int *p = a; p && p[0]; p += 2) {
        switch (p[0]) {
        case WGL_CONTEXT_MAJOR_VERSION_ARB: major = p[1]; break;
        case WGL_CONTEXT_MINOR_VERSION_ARB: minor = p[1]; break;
        case WGL_CONTEXT_FLAGS_ARB: flags = p[1]; break;
        case WGL_CONTEXT_PROFILE_MASK_ARB: profile = p[1]; break;
        case WGL_CONTEXT_RESET_NOTIFICATION_STRATEGY_ARB: reset = p[1]; break;
        case WGL_CONTEXT_OPENGL_NO_ERROR_ARB: no_error = p[1]; break;
        case WGL_CONTEXT_LAYER_PLANE_ARB: if (p[1]) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; } break;
        case WGL_CONTEXT_RELEASE_BEHAVIOR_ARB: break;
        default: tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr;
        }
    }
    if (profile & ~7 || !profile || (profile & (profile - 1))) { tt_set_last_error(ERROR_INVALID_PROFILE_ARB); return nullptr; }
    EGLenum api = profile == WGL_CONTEXT_ES2_PROFILE_BIT_EXT ? EGL_OPENGL_ES_API : EGL_OPENGL_API;
    auto build_attrs = [&](int maj, int min, bool force_compat) {
        std::vector<EGLint> attrs = { EGL_CONTEXT_MAJOR_VERSION, maj, EGL_CONTEXT_MINOR_VERSION, min };
        if (api == EGL_OPENGL_API && (maj > 3 || (maj == 3 && min >= 2)))   /* profiles exist from 3.2 on */
            attrs.insert(attrs.end(), { EGL_CONTEXT_OPENGL_PROFILE_MASK,
                (!force_compat && profile == WGL_CONTEXT_CORE_PROFILE_BIT_ARB)
                    ? EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT : EGL_CONTEXT_OPENGL_COMPATIBILITY_PROFILE_BIT });
        if (flags & WGL_CONTEXT_DEBUG_BIT_ARB) attrs.insert(attrs.end(), { EGL_CONTEXT_OPENGL_DEBUG, EGL_TRUE });
        if ((flags & WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB) && api == EGL_OPENGL_API && maj >= 3)
            attrs.insert(attrs.end(), { EGL_CONTEXT_OPENGL_FORWARD_COMPATIBLE, EGL_TRUE });
        if (flags & WGL_CONTEXT_ROBUST_ACCESS_BIT_ARB) attrs.insert(attrs.end(), { EGL_CONTEXT_OPENGL_ROBUST_ACCESS, EGL_TRUE });
        if (reset == WGL_LOSE_CONTEXT_ON_RESET_ARB) attrs.insert(attrs.end(), { EGL_CONTEXT_OPENGL_RESET_NOTIFICATION_STRATEGY, EGL_LOSE_CONTEXT_ON_RESET });
        if (no_error && has_no_error) attrs.insert(attrs.end(), { EGL_CONTEXT_OPENGL_NO_ERROR_KHR, EGL_TRUE });
        attrs.push_back(EGL_NONE);
        return attrs;
    };
    DWORD err = ERROR_INVALID_VERSION_ARB;
    int fmt = dc ? tt_wglGetPixelFormat(dc) : 0;
    glctx *c = nullptr;
    /* WGL ICDs expose GL_ARB_compatibility on non-forward-compatible OpenGL 3.1 contexts, whereas Mesa EGL
     * upgrades a bare 3.1 request to a 4.6 core profile where glGetString(GL_EXTENSIONS) returns NULL. */
    if (api == EGL_OPENGL_API && major == 3 && minor == 1 && !(flags & WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB))
        c = create_ctx(share_h, build_attrs(3, 2, true), api, fmt, &err);
    if (!c && err != ERROR_INVALID_OPERATION_)
        c = create_ctx(share_h, build_attrs(major, minor, false), api, fmt, &err);
    if (!c) { tt_set_last_error(err); return nullptr; }
    return c;
}
static WINAPI void *tt_wglCreateContext(HDC dc)
{
    if (!gl_ready()) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return nullptr; }
    if (!valid_dc(dc)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    /* the newest compatibility-profile version, like a Windows ICD */
    int fmt = dc ? tt_wglGetPixelFormat(dc) : 0;
    /* a window without a pixel format (SetPixelFormat first), as on Windows */
    if (!fmt && dc && format_window(dc)) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return nullptr; }
    glctx *c = create_ctx(nullptr, { EGL_NONE }, EGL_OPENGL_API, fmt, nullptr);
    if (!c) { tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT); return nullptr; }
    return c;
}
static WINAPI void *tt_wglCreateLayerContext(HDC dc, int layer)
{
    if (layer) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    return tt_wglCreateContext(dc);
}
static WINAPI BOOL tt_wglDeleteContext(void *h)
{
    pid_t me = (pid_t)syscall(SYS_gettid);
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
    if (cur_ctx == c) {
        if (clr_core && p_glDebugMessageCallback) p_glDebugMessageCallback(nullptr, nullptr);
        if (clr_arb && p_glDebugMessageCallbackARB) p_glDebugMessageCallbackARB(nullptr, nullptr);
        if (clr_amd && p_glDebugMessageCallbackAMD) p_glDebugMessageCallbackAMD(nullptr, nullptr);
        release_current_locked();
    }
    contexts.erase(it);
    EGLContext ectx = c->ctx;
    pthread_mutex_unlock(&gl_lock);
    h_eglDestroyContext(dpy, ectx);
    tt::kill_magic(c->magic);
    delete c;
    return TRUE;
}
static WINAPI BOOL tt_wglMakeCurrent(HDC dc, void *h)
{
    if (!h) { if (gl_ok) make_current(nullptr, nullptr, nullptr); return TRUE; }
    return make_current(dc, dc, h);
}
static WINAPI BOOL tt_wglMakeContextCurrentARB(HDC draw, HDC read, void *h)
{
    if (!h) { if (gl_ok) make_current(nullptr, nullptr, nullptr); return TRUE; }
    return make_current(draw, read, h);
}
static WINAPI void *tt_wglGetCurrentContext(void) { return cur_ctx; }
/* glu32's mipmap code (third_party/glu/wine/mipmap.c): fails without a current context, as Windows' does */
extern "C" void *tt_gl_current_context(void) { return cur_ctx; }
static WINAPI HDC tt_wglGetCurrentDC(void) { return cur_dc; }
static WINAPI HDC tt_wglGetCurrentReadDCARB(void) { return cur_rdc; }
/* EGL shares at creation: a context not used yet is recreated sharing with `a` */
static WINAPI BOOL tt_wglShareLists(void *ha, void *hb)
{
    pthread_mutex_lock(&gl_lock);
    auto ita = contexts.find(ha), itb = contexts.find(hb);
    if (ita == contexts.end() || itb == contexts.end()) { pthread_mutex_unlock(&gl_lock); tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    glctx *a = ita->second, *b = itb->second;
    if (b->used || b->owner) { pthread_mutex_unlock(&gl_lock); TT_FIXME("wglShareLists on a context already in use\n"); tt_set_last_error(ERROR_BUSY_); return FALSE; }
    EGLenum prev_api = h_eglQueryAPI ? h_eglQueryAPI() : (cur_ctx ? cur_ctx->api : EGL_OPENGL_API);
    if (prev_api != b->api) h_eglBindAPI(b->api);
    EGLConfig cfg = has_no_config ? EGL_NO_CONFIG_KHR : fmts[0].cfg;
    EGLContext nc = h_eglCreateContext(dpy, cfg, a->ctx, b->attrs.data());
    if (prev_api != b->api && prev_api != EGL_NONE) h_eglBindAPI(prev_api);
    if (nc == EGL_NO_CONTEXT) { pthread_mutex_unlock(&gl_lock); tt_set_last_error(ERROR_INVALID_OPERATION_); return FALSE; }
    EGLContext old = b->ctx;
    b->ctx = nc; b->share = a;
    pthread_mutex_unlock(&gl_lock);
    h_eglDestroyContext(dpy, old);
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
    pid_t me = (pid_t)syscall(SYS_gettid);
    pthread_mutex_lock(&gl_lock);
    auto ita = contexts.find(ha), itb = contexts.find(hb);
    if (ita == contexts.end() || itb == contexts.end()) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    glctx *src = ita->second, *dst = itb->second;
    if (dst->owner != 0 || (src->owner != 0 && src->owner != me)) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_BUSY_);
        return FALSE;
    }
    if (src->api != dst->api || (src->fmt && dst->fmt && src->fmt != dst->fmt)) {
        pthread_mutex_unlock(&gl_lock);
        tt_set_last_error(ERROR_INVALID_PIXEL_FORMAT);
        return FALSE;
    }
    if (src != dst && mask != 0) {
        pthread_mutex_lock(&dbg_lock);
        auto sit = dbg_slots.find(src->dbg_id);
        if (sit != dbg_slots.end()) {
            gl_dbg_slot src_copy = sit->second;
            gl_dbg_slot &ds = dbg_slots[dst->dbg_id];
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
    pthread_mutex_unlock(&gl_lock);
    return TRUE;
}

static WINAPI BOOL tt_wglSwapIntervalEXT(int n)
{
    if (!cur_draw) { tt_set_last_error(ERROR_INVALID_OPERATION_); return FALSE; }
    pthread_mutex_lock(&gl_lock);
    cur_draw->interval = n < 0 ? 1 : n;   /* adaptive (-1): late frames are not held back anyway */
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
static WINAPI DWORD tt_wglSwapMultipleBuffers(UINT n, const WGLSWAP_ *s) { DWORD r = 0; for (UINT i = 0; i < n; i++) if (swap_buffers(s[i].hdc)) r |= 1u << i; return r; }

static const char wgl_extensions[] =
    "WGL_ARB_extensions_string WGL_EXT_extensions_string WGL_ARB_create_context WGL_ARB_create_context_profile "
    "WGL_ARB_create_context_robustness WGL_ARB_create_context_no_error WGL_EXT_create_context_es2_profile "
    "WGL_EXT_create_context_es_profile WGL_ARB_pixel_format WGL_ARB_multisample WGL_ARB_framebuffer_sRGB "
    "WGL_EXT_framebuffer_sRGB WGL_EXT_colorspace WGL_EXT_swap_control WGL_EXT_swap_control_tear WGL_ARB_make_current_read";
static WINAPI const char *tt_wglGetExtensionsStringARB(HDC dc) { (void)dc; return wgl_extensions; }
static WINAPI const char *tt_wglGetExtensionsStringEXT(void) { return wgl_extensions; }

/* ------------------------------------------------------------------ debug callbacks */

static void host_debug(GLenum src, GLenum type, GLuint id, GLenum sev, GLsizei len, const GLchar *msg, const void *user)
{
    app_debugproc fn = nullptr;
    const void *u = nullptr;
    pthread_mutex_lock(&dbg_lock);
    auto it = dbg_slots.find((uintptr_t)user);
    if (it != dbg_slots.end()) { fn = it->second.dbg; u = it->second.dbg_user; }
    pthread_mutex_unlock(&dbg_lock);
    if (!fn) return;
    tt_ensure_thread();   /* the driver may report from a thread of its own (glthread) */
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
    if (!fn) return;
    tt_ensure_thread();
    fn(id, cat, sev, len, msg, u);
}
/* the app's callbacks are ms_abi: stored, and a SysV trampoline registered in their place */
static WINAPI void tt_glDebugMessageCallback(GLDEBUGPROC cb, const void *user)
{
    if (!cur_ctx || !p_glDebugMessageCallback) return;
    uintptr_t id = cur_ctx->dbg_id;
    pthread_mutex_lock(&dbg_lock);
    gl_dbg_slot &s = dbg_slots[id];
    s.dbg = (app_debugproc)cb; s.dbg_user = user; s.core_set = cb != nullptr;
    pthread_mutex_unlock(&dbg_lock);
    p_glDebugMessageCallback(cb ? host_debug : nullptr, cb ? (void *)id : nullptr);
}
static WINAPI void tt_glDebugMessageCallbackARB(GLDEBUGPROCARB cb, const void *user)
{
    if (!cur_ctx || !p_glDebugMessageCallbackARB) return;
    uintptr_t id = cur_ctx->dbg_id;
    pthread_mutex_lock(&dbg_lock);
    gl_dbg_slot &s = dbg_slots[id];
    s.dbg = (app_debugproc)cb; s.dbg_user = user; s.arb_set = cb != nullptr;
    pthread_mutex_unlock(&dbg_lock);
    p_glDebugMessageCallbackARB(cb ? host_debug : nullptr, cb ? (void *)id : nullptr);
}
static WINAPI void tt_glDebugMessageCallbackAMD(GLDEBUGPROCAMD cb, void *user)
{
    if (!cur_ctx || !p_glDebugMessageCallbackAMD) return;
    uintptr_t id = cur_ctx->dbg_id;
    pthread_mutex_lock(&dbg_lock);
    gl_dbg_slot &s = dbg_slots[id];
    s.dbg_amd = (app_debugproc_amd)cb; s.dbg_amd_user = user; s.amd_set = cb != nullptr;
    pthread_mutex_unlock(&dbg_lock);
    p_glDebugMessageCallbackAMD(cb ? host_debug_amd : nullptr, cb ? (void *)id : nullptr);
}

/* ------------------------------------------------------------------ fonts */

struct GLYPHMETRICS_ { UINT gmBlackBoxX, gmBlackBoxY; POINT gmptGlyphOrigin; short gmCellIncX, gmCellIncY; };
static BOOL use_font_bitmaps(HDC dc, DWORD first, DWORD count, DWORD base)
{
    if (!cur_ctx || !p_glNewList) { tt_set_last_error(ERROR_INVALID_OPERATION_); return FALSE; }
    static const struct { WORD f; short v; } mat[4] = { { 0, 1 }, { 0, 0 }, { 0, 0 }, { 0, 1 } };   /* identity MAT2 */
    GLint align; p_glGetIntegerv(GL_UNPACK_ALIGNMENT, &align);
    p_glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
    std::vector<uint8_t> buf, flip;
    for (DWORD i = 0; i < count; i++) {
        GLYPHMETRICS_ gm = {};
        DWORD n = tt_gdi_glyph_outline(dc, first + i, 1 /* GGO_BITMAP */, &gm, 0, nullptr, mat);
        if (n == 0xFFFFFFFF) { p_glPixelStorei(GL_UNPACK_ALIGNMENT, align); return FALSE; }
        buf.assign(n ? n : 4, 0);
        if (n) tt_gdi_glyph_outline(dc, first + i, 1, &gm, n, buf.data(), mat);
        p_glNewList(base + i, GL_COMPILE);
        if (!n) p_glBitmap(0, 0, 0, 0, gm.gmCellIncX, gm.gmCellIncY, nullptr);
        else {   /* GDI rows go down, glBitmap rows go up */
            size_t pitch = ((gm.gmBlackBoxX + 31) / 32) * 4;
            flip.resize(pitch * gm.gmBlackBoxY);
            for (UINT y = 0; y < gm.gmBlackBoxY; y++) memcpy(&flip[y * pitch], &buf[(gm.gmBlackBoxY - 1 - y) * pitch], pitch);
            p_glBitmap((GLsizei)gm.gmBlackBoxX, (GLsizei)gm.gmBlackBoxY, (GLfloat)-gm.gmptGlyphOrigin.x,
                       (GLfloat)((int)gm.gmBlackBoxY - gm.gmptGlyphOrigin.y), gm.gmCellIncX, gm.gmCellIncY, flip.data());
        }
        p_glEndList();
    }
    p_glPixelStorei(GL_UNPACK_ALIGNMENT, align);
    return TRUE;
}
static WINAPI BOOL tt_wglUseFontBitmapsW(HDC dc, DWORD first, DWORD count, DWORD base) { return use_font_bitmaps(dc, first, count, base); }
static WINAPI BOOL tt_wglUseFontBitmapsA(HDC dc, DWORD first, DWORD count, DWORD base) { return use_font_bitmaps(dc, first, count, base); }
static WINAPI BOOL tt_wglUseFontOutlinesW(HDC dc, DWORD a, DWORD b, DWORD c, float d, float e, int f, void *g)
{ (void)dc; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; TT_FIXME("wglUseFontOutlines\n"); tt_set_last_error(ERROR_INVALID_OPERATION_); return FALSE; }
static WINAPI BOOL tt_wglUseFontOutlinesA(HDC dc, DWORD a, DWORD b, DWORD c, float d, float e, int f, void *g) { return tt_wglUseFontOutlinesW(dc, a, b, c, d, e, f, g); }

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
static const char *required_gl_ext(const char *name)
{
    /* Mesa/libglvnd's eglGetProcAddress returns a non-NULL generic stub for any gl* name,
     * even for unsupported vendor extensions; gate known vendor-extension families against GL_EXTENSIONS. */
    if (!strcmp(name, "glSignalVkFenceNV")) return "GL_NV_draw_vulkan_image";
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
    size_t len = 0;
    if (!name || !tt_safe_strnlen(name, 1, 256, &len) || len == 0 || len >= 256 || !gl_ready()) return nullptr;
    for (auto &e : wgl_ext) if (!strcmp(e.name, name)) return e.fn;
    const char *req = required_gl_ext(name);
    const gl_func *f = req && !gl_ctx_has_ext(req) ? nullptr : gl_find(name);
    if (f && *f->host != (void *)gl_noop) return f->thunk;
    tt_set_last_error(ERROR_PROC_NOT_FOUND);
    return nullptr;
}
static WINAPI void *tt_wglGetDefaultProcAddress(const char *name)
{
    size_t len = 0;
    if (!name || !tt_safe_strnlen(name, 1, 256, &len) || len == 0 || len >= 256 || !gl_ready()) return nullptr;
    for (auto &e : wgl_ext) if (!strcmp(e.name, name)) return e.fn;
    const gl_func *f = gl_find(name);
    if (!f) return nullptr;
    void *cur = __atomic_load_n(f->host, __ATOMIC_ACQUIRE);
    if (cur == (void *)gl_noop && h_eglGetProcAddress) {
        if (void *p = (void *)h_eglGetProcAddress(name)) {
            p = wrap_gl_win32_get(name, p);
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
static_assert(offsetof(wgl_dmabuf_desc_, modifier) == 16 && sizeof(wgl_dmabuf_desc_) == 24 && alignof(wgl_dmabuf_desc_) == 8);
typedef EGLBoolean (*export_query_t)(EGLDisplay, void *, int *, int *, uint64_t *);
typedef EGLBoolean (*export_t)(EGLDisplay, void *, int *, EGLint *, EGLint *);
typedef void *(*create_image_t)(EGLDisplay, EGLContext, EGLenum, EGLClientBuffer, const intptr_t *);
typedef EGLBoolean (*destroy_image_t)(EGLDisplay, void *);
static bool dmabuf_export_ready(export_query_t *q, export_t *e, create_image_t *c, destroy_image_t *d)
{
    pthread_once(&gl_once, gl_init);
    if (!gl_ok || dpy == EGL_NO_DISPLAY) return false;
    const char *ext = h_eglQueryString(dpy, EGL_EXTENSIONS);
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
    return dmabuf_export_ready(&q, &e, &c, &d);
}
static WINAPI BOOL tt_wglWineExportDmaBufWINE(unsigned texture, unsigned target, wgl_dmabuf_desc_ *desc, int *fd)
{
    if (fd) *fd = -1;
    if (!desc || !fd || !texture || target != 0x0DE1 /* GL_TEXTURE_2D */) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    export_query_t q; export_t e; create_image_t c; destroy_image_t d;
    if (!cur_ctx || !dmabuf_export_ready(&q, &e, &c, &d)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    const intptr_t attrs[] = { 0x30BC /* EGL_GL_TEXTURE_LEVEL */, 0, EGL_NONE };
    void *img = c(dpy, cur_ctx->ctx, 0x30B1 /* EGL_GL_TEXTURE_2D */, (EGLClientBuffer)(uintptr_t)texture, attrs);
    if (!img) { tt_set_last_error(ERROR_INVALID_DATA); return FALSE; }
    int fourcc = 0, planes = 0, fds[4] = { -1, -1, -1, -1 };
    uint64_t mod[4] = {};
    EGLint strides[4] = {}, offsets[4] = {};
    BOOL ok = q(dpy, img, &fourcc, &planes, mod) && planes == 1 && e(dpy, img, fds, strides, offsets);
    d(dpy, img);
    if (!ok || fds[0] < 0) {
        for (int f : fds) if (f >= 0) close(f);
        tt_set_last_error(ERROR_NOT_SUPPORTED);   /* multi-plane or unexportable images */
        return FALSE;
    }
    desc->fourcc = (UINT)fourcc; desc->stride = (UINT)strides[0]; desc->offset = (UINT)offsets[0]; desc->modifier = mod[0];
    *fd = fds[0];
    return TRUE;
}
static WINAPI void tt_wglWineCloseDmaBufWINE(int fd) { if (fd >= 0) close(fd); }
enum { HWND_DMABUF_CHANNEL_ERROR_ = 2, HWND_DMABUF_CHANNEL_CLOSED_ = 3 };
static WINAPI int tt_wglWineHwndDmaBufOpenProducerWINE(HWND h) { (void)h; return -1; }
static WINAPI UINT tt_wglWineHwndDmaBufGetCapsWINE(HWND h, void *caps, void *mods, UINT max, UINT *count)
{
    (void)h; (void)mods; (void)max;
    if (caps) memset(caps, 0, 8);
    if (count) *count = 0;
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
