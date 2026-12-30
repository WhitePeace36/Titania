/*
 * glu32.dll: the OpenGL Utility Library (GLU 1.2, as Windows ships it) over opengl32.
 *
 * The library is SGI's reference GLU (third_party/glu, README there): the tessellator, quadrics, mipmap
 * builders and projection helpers from Wine's dlls/glu32 (SGI's code with Windows' behaviour), the NURBS
 * renderer from Mesa's libGLU (Wine has none). It is compiled with the Windows calling convention on its API
 * and on the application's callbacks, so its functions are the exports themselves. GL calls go straight to
 * the host driver through opengl32's function slots (third_party/glu/compat/glu_gl.h); the host libGLU is
 * never loaded.
 *
 * This file: the export table, the error and version strings, gluCheckExtension and the GL slot binding.
 * Without a context GL calls are no-ops (opengl32's gl_noop); the mipmap builders fail as Windows' do.
 */
#include "titania.h"
#include <GL/gl.h>
#define GLU_GL_NO_REDIRECT
#include "../third_party/glu/compat/glu_gl.h"

void **tt_gl_host_slot(const char *name);   /* src/opengl.cpp */
extern "C" void *tt_gl_current_context(void);

/* ---- GL slots: opengl32's host pointers, bound once (they hold the driver's functions after the first WGL call) */
#define GLU_GL_SLOT(f) __typeof__(f) **glu_slot_##f;
extern "C" { GLU_GL_FUNCS(GLU_GL_SLOT) }
#undef GLU_GL_SLOT

__attribute__((constructor)) static void glu_bind_gl(void)
{
#define GLU_GL_BIND(f) glu_slot_##f = (__typeof__(f) **)tt_gl_host_slot(#f);
    GLU_GL_FUNCS(GLU_GL_BIND)
#undef GLU_GL_BIND
}

namespace {

/* Windows' strings (GLU 1.2); the NURBS ones are SGI's */
#define GLU_ERRORS(X) \
    X(GL_NO_ERROR, "no error") \
    X(GL_INVALID_ENUM, "invalid enumerant") \
    X(GL_INVALID_VALUE, "invalid value") \
    X(GL_INVALID_OPERATION, "invalid operation") \
    X(GL_STACK_OVERFLOW, "stack overflow") \
    X(GL_STACK_UNDERFLOW, "stack underflow") \
    X(GL_OUT_OF_MEMORY, "out of memory") \
    X(0x8031 /* GL_TABLE_TOO_LARGE */, "table too large") \
    X(0x0506 /* GL_INVALID_FRAMEBUFFER_OPERATION */, "invalid framebuffer operation") \
    X(100900 /* GLU_INVALID_ENUM */, "invalid enumerant") \
    X(100901 /* GLU_INVALID_VALUE */, "invalid value") \
    X(100902 /* GLU_OUT_OF_MEMORY */, "out of memory") \
    X(100903 /* GLU_INCOMPATIBLE_GL_VERSION */, "incompatible gl version") \
    X(100151 /* GLU_TESS_ERROR1 */, "gluTessBeginPolygon() must precede a gluTessEndPolygon()") \
    X(100152, "gluTessBeginContour() must precede a gluTessEndContour()") \
    X(100153, "gluTessEndPolygon() must follow a gluTessBeginPolygon()") \
    X(100154, "gluTessEndContour() must follow a gluTessBeginContour()") \
    X(100155, "a coordinate is too large") \
    X(100156, "need combine callback") \
    X(100251 /* GLU_NURBS_ERROR1 */, "spline order un-supported") \
    X(100252, "too few knots") \
    X(100253, "valid knot range is empty") \
    X(100254, "decreasing knot sequence knot") \
    X(100255, "knot multiplicity greater than order of spline") \
    X(100256, "gluEndCurve() must follow gluBeginCurve()") \
    X(100257, "gluBeginCurve() must precede gluEndCurve()") \
    X(100258, "missing or extra geometric data") \
    X(100259, "can't draw piecewise linear trimming curves") \
    X(100260, "missing or extra domain data") \
    X(100261, "missing or extra domain data") \
    X(100262, "gluEndTrim() must precede gluEndSurface()") \
    X(100263, "gluBeginSurface() must precede gluEndSurface()") \
    X(100264, "curve of improper type passed as trim curve") \
    X(100265, "gluBeginSurface() must precede gluBeginTrim()") \
    X(100266, "gluEndTrim() must follow gluBeginTrim()") \
    X(100267, "gluBeginTrim() must precede gluEndTrim()") \
    X(100268, "invalid or missing trim curve") \
    X(100269, "gluBeginTrim() must precede gluPwlCurve()") \
    X(100270, "piecewise linear trimming curve referenced twice") \
    X(100271, "piecewise linear trimming curve and nurbs curve mixed") \
    X(100272, "improper usage of trim data type") \
    X(100273, "nurbs curve referenced twice") \
    X(100274, "nurbs curve and piecewise linear trimming curve mixed") \
    X(100275, "nurbs surface referenced twice") \
    X(100276, "invalid property") \
    X(100277, "gluEndSurface() must follow gluBeginSurface()") \
    X(100278, "intersecting or misoriented trim curves") \
    X(100279, "intersecting trim curves") \
    X(100280, "UNUSED") \
    X(100281, "unconnected trim curves") \
    X(100282, "unknown knot error") \
    X(100283, "negative vertex count encountered") \
    X(100284, "negative byte-stride encountered") \
    X(100285, "unknown type descriptor") \
    X(100286, "null control point reference") \
    X(100287, "duplicate point on piecewise linear trimming curve")

struct glu_error { GLenum code; const char *str; const char16_t *wstr; };
#define GLU_ERR(c, s) { (GLenum)(c), s, u"" s },
const glu_error errors[] = { GLU_ERRORS(GLU_ERR) };
#undef GLU_ERR

const glu_error *find_error(GLenum code)
{
    for (const glu_error &e : errors) if (e.code == code) return &e;
    return nullptr;
}

constexpr size_t kNumGluErrors = sizeof(errors) / sizeof(errors[0]);
char *g_glu_err_str[kNumGluErrors] = {};
WCHAR *g_glu_err_wstr[kNumGluErrors] = {};

const char *glu_guest_cstr(char **slot, const char *lit)
{
    char *cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    size_t len = strlen(lit) + 1u;
    char *p = static_cast<char *>(tt_heap_alloc(len, false));
    if (!p) return nullptr;
    memcpy(p, lit, len);
    char *expected = nullptr;
    if (!__atomic_compare_exchange_n(slot, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}

const WCHAR *glu_guest_wstr(WCHAR **slot, const char16_t *lit)
{
    WCHAR *cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    size_t n = 0;
    while (lit[n]) n++;
    size_t bytes = (n + 1u) * sizeof(WCHAR);
    WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!p) return nullptr;
    memcpy(p, lit, bytes);
    WCHAR *expected = nullptr;
    if (!__atomic_compare_exchange_n(slot, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}

}  // namespace

static WINAPI const GLubyte *tt_gluErrorString(GLenum code)
{
    const glu_error *e = find_error(code);
    if (!e) return nullptr;
    size_t idx = (size_t)(e - errors);
    return (const GLubyte *)glu_guest_cstr(&g_glu_err_str[idx], e->str);
}
static WINAPI const WCHAR *tt_gluErrorUnicodeStringEXT(GLenum code)
{
    const glu_error *e = find_error(code);
    if (!e) return nullptr;
    size_t idx = (size_t)(e - errors);
    return glu_guest_wstr(&g_glu_err_wstr[idx], e->wstr);
}
static WINAPI const GLubyte *tt_gluGetString(GLenum name)
{
    static char *s_ver = nullptr;
    static char *s_ext = nullptr;
    switch (name) {
    case 100800 /* GLU_VERSION */: return (const GLubyte *)glu_guest_cstr(&s_ver, "1.2.2.0 Microsoft Corporation");   /* Windows' string */
    case 100801 /* GLU_EXTENSIONS */: return (const GLubyte *)glu_guest_cstr(&s_ext, "");   /* Wine's; Windows' value unverified */
    }
    return nullptr;
}
/* Windows glu32.dll is GLU 1.2.2.0 and does not export GLU 1.3's gluCheckExtension (verified Win11 26100). */

/* without a context SGI's code would parse glGetString's NULL; Windows returns GL_OUT_OF_MEMORY (Wine's tests) */
extern "C" {
WINAPI GLint gluBuild1DMipmaps(GLenum, GLint, GLsizei, GLenum, GLenum, const void *);
WINAPI GLint gluBuild2DMipmaps(GLenum, GLint, GLsizei, GLsizei, GLenum, GLenum, const void *);
}
static WINAPI GLint tt_gluBuild1DMipmaps(GLenum t, GLint i, GLsizei w, GLenum f, GLenum ty, const void *d)
{
    return tt_gl_current_context() ? gluBuild1DMipmaps(t, i, w, f, ty, d) : GL_OUT_OF_MEMORY;
}
static WINAPI GLint tt_gluBuild2DMipmaps(GLenum t, GLint i, GLsizei w, GLsizei h, GLenum f, GLenum ty, const void *d)
{
    return tt_gl_current_context() ? gluBuild2DMipmaps(t, i, w, h, f, ty, d) : GL_OUT_OF_MEMORY;
}

/* the GLU sources' functions (Windows ABI, third_party/glu): only their addresses are needed here */
#define GLU_SGI_FUNCS(X) \
    X(gluBeginCurve) X(gluBeginPolygon) X(gluBeginSurface) X(gluBeginTrim) \
    X(gluCylinder) X(gluDeleteNurbsRenderer) X(gluDeleteQuadric) X(gluDeleteTess) X(gluDisk) X(gluEndCurve) \
    X(gluEndPolygon) X(gluEndSurface) X(gluEndTrim) X(gluGetNurbsProperty) X(gluGetTessProperty) \
    X(gluLoadSamplingMatrices) X(gluLookAt) X(gluNewNurbsRenderer) X(gluNewQuadric) X(gluNewTess) X(gluNextContour) \
    X(gluNurbsCallback) X(gluNurbsCurve) X(gluNurbsProperty) X(gluNurbsSurface) X(gluOrtho2D) X(gluPartialDisk) \
    X(gluPerspective) X(gluPickMatrix) X(gluProject) X(gluPwlCurve) X(gluQuadricCallback) X(gluQuadricDrawStyle) \
    X(gluQuadricNormals) X(gluQuadricOrientation) X(gluQuadricTexture) X(gluScaleImage) X(gluSphere) \
    X(gluTessBeginContour) X(gluTessBeginPolygon) X(gluTessCallback) X(gluTessEndContour) X(gluTessEndPolygon) \
    X(gluTessNormal) X(gluTessProperty) X(gluTessVertex) X(gluUnProject)
#define GLU_DECL(f) void f();
extern "C" { GLU_SGI_FUNCS(GLU_DECL) }
#undef GLU_DECL
TT_EXPORTS("glu32", glu32,
    { "gluBeginCurve", (void *)gluBeginCurve },
    { "gluBeginPolygon", (void *)gluBeginPolygon },
    { "gluBeginSurface", (void *)gluBeginSurface },
    { "gluBeginTrim", (void *)gluBeginTrim },
    { "gluCylinder", (void *)gluCylinder },
    { "gluDeleteNurbsRenderer", (void *)gluDeleteNurbsRenderer },
    { "gluDeleteQuadric", (void *)gluDeleteQuadric },
    { "gluDeleteTess", (void *)gluDeleteTess },
    { "gluDisk", (void *)gluDisk },
    { "gluEndCurve", (void *)gluEndCurve },
    { "gluEndPolygon", (void *)gluEndPolygon },
    { "gluEndSurface", (void *)gluEndSurface },
    { "gluEndTrim", (void *)gluEndTrim },
    { "gluGetNurbsProperty", (void *)gluGetNurbsProperty },
    { "gluGetTessProperty", (void *)gluGetTessProperty },
    { "gluLoadSamplingMatrices", (void *)gluLoadSamplingMatrices },
    { "gluLookAt", (void *)gluLookAt },
    { "gluNewNurbsRenderer", (void *)gluNewNurbsRenderer },
    { "gluNewQuadric", (void *)gluNewQuadric },
    { "gluNewTess", (void *)gluNewTess },
    { "gluNextContour", (void *)gluNextContour },
    { "gluNurbsCallback", (void *)gluNurbsCallback },
    { "gluNurbsCurve", (void *)gluNurbsCurve },
    { "gluNurbsProperty", (void *)gluNurbsProperty },
    { "gluNurbsSurface", (void *)gluNurbsSurface },
    { "gluOrtho2D", (void *)gluOrtho2D },
    { "gluPartialDisk", (void *)gluPartialDisk },
    { "gluPerspective", (void *)gluPerspective },
    { "gluPickMatrix", (void *)gluPickMatrix },
    { "gluProject", (void *)gluProject },
    { "gluPwlCurve", (void *)gluPwlCurve },
    { "gluQuadricCallback", (void *)gluQuadricCallback },
    { "gluQuadricDrawStyle", (void *)gluQuadricDrawStyle },
    { "gluQuadricNormals", (void *)gluQuadricNormals },
    { "gluQuadricOrientation", (void *)gluQuadricOrientation },
    { "gluQuadricTexture", (void *)gluQuadricTexture },
    { "gluScaleImage", (void *)gluScaleImage },
    { "gluSphere", (void *)gluSphere },
    { "gluTessBeginContour", (void *)gluTessBeginContour },
    { "gluTessBeginPolygon", (void *)gluTessBeginPolygon },
    { "gluTessCallback", (void *)gluTessCallback },
    { "gluTessEndContour", (void *)gluTessEndContour },
    { "gluTessEndPolygon", (void *)gluTessEndPolygon },
    { "gluTessNormal", (void *)gluTessNormal },
    { "gluTessProperty", (void *)gluTessProperty },
    { "gluTessVertex", (void *)gluTessVertex },
    { "gluUnProject", (void *)gluUnProject },
    TT_X(gluBuild1DMipmaps), TT_X(gluBuild2DMipmaps), TT_X(gluErrorString), TT_X(gluErrorUnicodeStringEXT), TT_X(gluGetString))
