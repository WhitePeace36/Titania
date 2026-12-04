/* glu32.dll (imported, so the program only starts when every import resolves): strings, gluCheckExtension,
 * projection helpers, the tessellator with callbacks, quadrics (counted in GL feedback mode), mipmap builders
 * and gluScaleImage, NURBS curves/surfaces and their errors, every export by name. Headless: a pbuffer context. */
#include <windows.h>
#include <GL/gl.h>
#include <GL/glu.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CLOSE(a, b) (fabs((double)(a) - (double)(b)) < 1e-6)

/* ---- strings */
static void test_strings(void)
{
    CHECK(!strcmp((const char *)gluErrorString(GL_INVALID_ENUM), "invalid enumerant"));
    CHECK(!strcmp((const char *)gluErrorString(GL_NO_ERROR), "no error"));
    CHECK(!strcmp((const char *)gluErrorString(GLU_INVALID_VALUE), "invalid value"));
    CHECK(!strcmp((const char *)gluErrorString(GLU_OUT_OF_MEMORY), "out of memory"));
    CHECK(!strcmp((const char *)gluErrorString(GLU_TESS_MISSING_BEGIN_POLYGON), "gluTessBeginPolygon() must precede a gluTessEndPolygon()"));
    CHECK(!strcmp((const char *)gluErrorString(GLU_TESS_NEED_COMBINE_CALLBACK), "need combine callback"));
    CHECK(!strcmp((const char *)gluErrorString(GLU_NURBS_ERROR1), "spline order un-supported"));
    CHECK(!strcmp((const char *)gluErrorString(GLU_NURBS_ERROR37), "duplicate point on piecewise linear trimming curve"));
    CHECK(gluErrorString(12345) == NULL);
    CHECK(gluErrorString(GLU_NURBS_ERROR37 + 1) == NULL);
    const WCHAR *w = gluErrorUnicodeStringEXT(GLU_INVALID_ENUM);
    CHECK(w && !lstrcmpW(w, L"invalid enumerant"));
    CHECK(gluErrorUnicodeStringEXT(12345) == NULL);
    CHECK(!strcmp((const char *)gluGetString(GLU_VERSION), "1.2.2.0 Microsoft Corporation"));
    CHECK(gluGetString(GLU_EXTENSIONS) && !gluGetString(GLU_EXTENSIONS)[0]);
    CHECK(gluGetString(GL_VENDOR) == NULL);

    GLboolean (WINAPI *check)(const GLubyte *, const GLubyte *) =
        (void *)GetProcAddress(GetModuleHandleA("glu32.dll"), "gluCheckExtension");
    CHECK(check != NULL);
    if (check) {
        const GLubyte *list = (const GLubyte *)"  GL_ARB_a GL_ARB_ab  GL_EXT_c";
        CHECK(check((const GLubyte *)"GL_ARB_a", list));
        CHECK(check((const GLubyte *)"GL_ARB_ab", list));
        CHECK(check((const GLubyte *)"GL_EXT_c", list));
        CHECK(!check((const GLubyte *)"GL_ARB", list));
        CHECK(!check((const GLubyte *)"GL_EXT_cd", list));
        CHECK(!check((const GLubyte *)"", list));
        CHECK(!check((const GLubyte *)"GL_ARB_a GL_ARB_ab", list));
        CHECK(!check((const GLubyte *)"GL_ARB_a", (const GLubyte *)""));
        CHECK(!check(NULL, list) && !check((const GLubyte *)"GL_ARB_a", NULL));
    }
}

/* ---- projection without GL */
static void test_project(void)
{
    static const GLdouble ident[16] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1 };
    /* a perspective projection (as gluPerspective(90, 1, 1, 100) builds it) and a translated, scaled model */
    const double f = 1.0, n = 1.0, fa = 100.0;
    GLdouble proj[16] = { f,0,0,0, 0,f,0,0, 0,0,(fa+n)/(n-fa),-1, 0,0,2*fa*n/(n-fa),0 };
    GLdouble model[16] = { 2,0,0,0, 0,2,0,0, 0,0,2,0, 0.5,-0.25,-10,1 };
    GLint vp[4] = { 10, 20, 640, 480 };
    GLdouble wx, wy, wz, ox, oy, oz;
    CHECK(gluProject(0.3, -0.7, 1.1, model, proj, vp, &wx, &wy, &wz) == GL_TRUE);
    CHECK(gluUnProject(wx, wy, wz, model, proj, vp, &ox, &oy, &oz) == GL_TRUE);
    CHECK(fabs(ox - 0.3) < 1e-9 && fabs(oy + 0.7) < 1e-9 && fabs(oz - 1.1) < 1e-9);
    /* identity: object (0,0,0) maps to the viewport's centre and depth 0.5 */
    CHECK(gluProject(0, 0, 0, ident, ident, vp, &wx, &wy, &wz) == GL_TRUE);
    CHECK(CLOSE(wx, 10 + 320) && CLOSE(wy, 20 + 240) && CLOSE(wz, 0.5));
    /* w = 0 after the transform, and a singular matrix: failure */
    static const GLdouble zero[16];
    CHECK(gluProject(1, 2, 3, ident, zero, vp, &wx, &wy, &wz) == GL_FALSE);
    CHECK(gluUnProject(1, 2, 0.5, ident, zero, vp, &ox, &oy, &oz) == GL_FALSE);
}

/* ---- tessellator: callbacks are CALLBACK (stdcall on x86) */
static int t_begin, t_end, t_verts, t_err, t_combine, t_mode, t_flags;
static double t_area, t_tri[3][3];
static void *t_poly_data;
static void CALLBACK tb(GLenum mode) { t_begin++; t_mode = mode; }
static void CALLBACK te(void) { t_end++; }
static void CALLBACK tflag(GLboolean f) { (void)f; t_flags++; }
static void CALLBACK tv(void *data)
{
    const GLdouble *v = data;
    memcpy(t_tri[t_verts % 3], v, sizeof t_tri[0]);
    if (++t_verts % 3 == 0)
        t_area += 0.5 * ((t_tri[1][0] - t_tri[0][0]) * (t_tri[2][1] - t_tri[0][1]) - (t_tri[2][0] - t_tri[0][0]) * (t_tri[1][1] - t_tri[0][1]));
}
static void CALLBACK terr(GLenum e) { if (!t_err) t_err = e; }   /* the first one */
static GLdouble combined[16][3];
static void CALLBACK tcombine_data(GLdouble c[3], void *d[4], GLfloat w[4], void **out, void *poly)
{
    (void)d; (void)w;
    t_poly_data = poly;
    GLdouble *v = combined[t_combine++ & 15];
    memcpy(v, c, 3 * sizeof *v);
    *out = v;
}
static void tess_reset(void) { t_begin = t_end = t_verts = t_err = t_combine = t_mode = t_flags = 0; t_area = 0; t_poly_data = NULL; }

static void test_tess(void)
{
    GLUtesselator *t = gluNewTess();
    CHECK(t != NULL);
    if (!t) return;
    gluTessCallback(t, GLU_TESS_BEGIN, (void (CALLBACK *)())tb);
    gluTessCallback(t, GLU_TESS_END, (void (CALLBACK *)())te);
    gluTessCallback(t, GLU_TESS_VERTEX, (void (CALLBACK *)())tv);
    gluTessCallback(t, GLU_TESS_ERROR, (void (CALLBACK *)())terr);
    gluTessCallback(t, GLU_TESS_EDGE_FLAG, (void (CALLBACK *)())tflag);   /* forces separate triangles */

    /* a concave L (area 3) */
    static GLdouble L[6][3] = { {0,0,0}, {2,0,0}, {2,1,0}, {1,1,0}, {1,2,0}, {0,2,0} };
    tess_reset();
    gluTessBeginPolygon(t, NULL);
    gluTessBeginContour(t);
    for (int i = 0; i < 6; i++) gluTessVertex(t, L[i], L[i]);
    gluTessEndContour(t);
    gluTessEndPolygon(t);
    CHECK(t_err == 0 && t_begin == 1 && t_end == 1 && t_mode == GL_TRIANGLES);
    CHECK(t_verts == 12 && t_flags > 0);   /* n - 2 = 4 triangles */
    CHECK(fabs(fabs(t_area) - 3.0) < 1e-9);

    /* the GLU 1.0 interface over the same code */
    tess_reset();
    gluBeginPolygon(t);
    for (int i = 0; i < 6; i++) gluTessVertex(t, L[i], L[i]);
    gluEndPolygon(t);
    CHECK(t_err == 0 && t_verts == 12 && fabs(fabs(t_area) - 3.0) < 1e-9);

    /* a square with a hole (odd winding): area 16 - 4 */
    static GLdouble outer[4][3] = { {0,0,0}, {4,0,0}, {4,4,0}, {0,4,0} }, hole[4][3] = { {1,1,0}, {1,3,0}, {3,3,0}, {3,1,0} };
    tess_reset();
    gluTessBeginPolygon(t, NULL);
    gluTessBeginContour(t); for (int i = 0; i < 4; i++) gluTessVertex(t, outer[i], outer[i]); gluTessEndContour(t);
    gluTessBeginContour(t); for (int i = 0; i < 4; i++) gluTessVertex(t, hole[i], hole[i]); gluTessEndContour(t);
    gluTessEndPolygon(t);
    CHECK(t_err == 0 && t_verts == 24 && fabs(fabs(t_area) - 12.0) < 1e-9);

    /* a bow tie: an intersection needs the combine callback */
    static GLdouble bow[4][3] = { {0,0,0}, {2,2,0}, {2,0,0}, {0,2,0} };
    tess_reset();
    gluTessBeginPolygon(t, NULL);
    gluTessBeginContour(t); for (int i = 0; i < 4; i++) gluTessVertex(t, bow[i], bow[i]); gluTessEndContour(t);
    gluTessEndPolygon(t);
    CHECK(t_err == GLU_TESS_NEED_COMBINE_CALLBACK);
    gluTessCallback(t, GLU_TESS_COMBINE_DATA, (void (CALLBACK *)())tcombine_data);
    tess_reset();
    gluTessBeginPolygon(t, (void *)0x1234);
    gluTessBeginContour(t); for (int i = 0; i < 4; i++) gluTessVertex(t, bow[i], bow[i]); gluTessEndContour(t);
    gluTessEndPolygon(t);
    CHECK(t_err == 0 && t_combine == 1 && t_poly_data == (void *)0x1234);
    CHECK(t_verts == 6 && fabs(combined[0][0] - 1) < 1e-9 && fabs(combined[0][1] - 1) < 1e-9);

    /* properties and misuse */
    GLdouble v = -1;
    gluGetTessProperty(t, GLU_TESS_WINDING_RULE, &v);
    CHECK(v == GLU_TESS_WINDING_ODD);
    gluTessProperty(t, GLU_TESS_WINDING_RULE, GLU_TESS_WINDING_POSITIVE);
    gluGetTessProperty(t, GLU_TESS_WINDING_RULE, &v);
    CHECK(v == GLU_TESS_WINDING_POSITIVE);
    tess_reset();
    gluTessProperty(t, GLU_TESS_WINDING_RULE, GLU_TESS_WINDING_ODD + 0.5);   /* not an integer */
    CHECK(t_err == GLU_INVALID_VALUE);
    tess_reset();
    gluTessProperty(t, GLU_TESS_TOLERANCE, 2.0);
    CHECK(t_err == GLU_INVALID_VALUE);
    gluGetTessProperty(t, GLU_TESS_WINDING_RULE, &v);
    CHECK(v == GLU_TESS_WINDING_POSITIVE);
    tess_reset();
    gluTessProperty(t, 42, 0);
    CHECK(t_err == GLU_INVALID_ENUM);
    tess_reset();
    gluTessEndContour(t);   /* nothing begun: the missing gluTessBeginPolygon first (then it begins one) */
    CHECK(t_err == GLU_TESS_MISSING_BEGIN_POLYGON);
    tess_reset();
    gluTessBeginPolygon(t, NULL);
    gluTessBeginPolygon(t, NULL);   /* nested: the open one is ended (as by gluTessEndPolygon) */
    CHECK(t_err == GLU_TESS_MISSING_END_POLYGON);
    gluTessEndPolygon(t);
    gluDeleteTess(t);
}

/* ---- GL context (pbuffer headless) */
static HDC make_context(void)
{
    WNDCLASSA wc = {0}; wc.style = CS_OWNDC; wc.lpfnWndProc = DefWindowProcA; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "TitaniaGLU";
    RegisterClassA(&wc);
    HWND h = CreateWindowExA(0, "TitaniaGLU", "glu", WS_OVERLAPPEDWINDOW, 0, 0, 128, 128, NULL, NULL, wc.hInstance, NULL);
    HDC dc = GetDC(h);
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    pfd.cDepthBits = 24;
    int fmt = ChoosePixelFormat(dc, &pfd);
    if (!fmt || !SetPixelFormat(dc, fmt, &pfd)) return NULL;
    HGLRC rc = wglCreateContext(dc);
    if (!rc || !wglMakeCurrent(dc, rc)) return NULL;
    return dc;
}

/* ---- quadrics, counted in feedback mode */
static GLenum q_err;
static void CALLBACK qerr(GLenum e) { q_err = e; }
static GLfloat fb[1 << 16];
static int count_tokens(GLint n, GLfloat token)
{
    int c = 0;
    for (GLint i = 0; i < n;) {
        GLfloat t = fb[i++];
        if (t == GL_POINT_TOKEN) { if (t == token) c++; i += 3; }
        else if (t == GL_LINE_TOKEN || t == GL_LINE_RESET_TOKEN) { if (token == GL_LINE_TOKEN) c++; i += 6; }
        else if (t == GL_POLYGON_TOKEN) { int k = (int)fb[i++]; if (t == token) c++; i += 3 * k; }
        else if (t == GL_PASS_THROUGH_TOKEN) i++;
        else { CHECK(!"feedback token"); break; }
    }
    return c;
}
static void feedback_begin(void)
{
    glMatrixMode(GL_PROJECTION); glLoadIdentity(); glOrtho(-2, 2, -2, 2, -2, 2);
    glMatrixMode(GL_MODELVIEW); glLoadIdentity();
    glFeedbackBuffer(sizeof fb / sizeof fb[0], GL_3D, fb);
    glRenderMode(GL_FEEDBACK);
}

static void test_quadrics(void)
{
    GLUquadric *q = gluNewQuadric();
    CHECK(q != NULL);
    if (!q) return;
    gluQuadricCallback(q, GLU_ERROR, (void (CALLBACK *)())qerr);
    gluQuadricDrawStyle(q, GLU_POINT);
    feedback_begin();
    gluSphere(q, 1.0, 8, 4);   /* SGI's point sphere: (stacks + 1) rings of slices points */
    GLint n = glRenderMode(GL_RENDER);
    CHECK(n > 0 && count_tokens(n, GL_POINT_TOKEN) == 5 * 8);
    CHECK(q_err == 0);

    gluQuadricDrawStyle(q, GLU_FILL);
    feedback_begin();
    gluSphere(q, 1.0, 12, 6);
    n = glRenderMode(GL_RENDER);
    CHECK(n > 0 && count_tokens(n, GL_POLYGON_TOKEN) >= 12 * 6);
    feedback_begin();
    gluCylinder(q, 1.0, 0.5, 1.0, 10, 2);
    gluDisk(q, 0.25, 1.0, 10, 2);
    gluPartialDisk(q, 0.25, 1.0, 10, 2, 0, 90);
    n = glRenderMode(GL_RENDER);
    CHECK(n > 0 && count_tokens(n, GL_POLYGON_TOKEN) > 0);

    /* errors go to the GLU_ERROR callback */
    gluQuadricDrawStyle(q, 42);
    CHECK(q_err == GLU_INVALID_ENUM);
    q_err = 0;
    gluSphere(q, -1.0, 8, 4);
    CHECK(q_err == GLU_INVALID_VALUE);
    q_err = 0;
    gluCylinder(q, 1, 1, 1, 1, 1);   /* fewer than 2 slices */
    CHECK(q_err == GLU_INVALID_VALUE);
    gluDeleteQuadric(q);
    CHECK(glGetError() == GL_NO_ERROR);
}

/* ---- projection helpers on the GL matrix stack */
static void test_matrices(void)
{
    GLdouble m[16];
    glMatrixMode(GL_PROJECTION); glLoadIdentity();
    gluPerspective(90.0, 2.0, 1.0, 3.0);
    glGetDoublev(GL_PROJECTION_MATRIX, m);
    CHECK(CLOSE(m[0], 0.5) && CLOSE(m[5], 1.0) && CLOSE(m[10], -2.0) && CLOSE(m[11], -1.0) && CLOSE(m[14], -3.0) && CLOSE(m[15], 0));
    glLoadIdentity();
    gluOrtho2D(0, 4, 0, 2);
    glGetDoublev(GL_PROJECTION_MATRIX, m);
    CHECK(CLOSE(m[0], 0.5) && CLOSE(m[5], 1.0) && CLOSE(m[10], -1.0) && CLOSE(m[12], -1.0) && CLOSE(m[13], -1.0));
    glMatrixMode(GL_MODELVIEW); glLoadIdentity();
    gluLookAt(0, 0, 5, 0, 0, 0, 0, 1, 0);   /* a translation by -5 along z */
    glGetDoublev(GL_MODELVIEW_MATRIX, m);
    CHECK(CLOSE(m[0], 1) && CLOSE(m[5], 1) && CLOSE(m[10], 1) && CLOSE(m[14], -5) && CLOSE(m[12], 0));
    glLoadIdentity();
    GLint vp[4] = { 0, 0, 100, 100 };
    gluPickMatrix(50, 50, 10, 10, vp);   /* scales by 100/10 around the centre */
    glGetDoublev(GL_MODELVIEW_MATRIX, m);
    CHECK(CLOSE(m[0], 10) && CLOSE(m[5], 10) && CLOSE(m[12], 0) && CLOSE(m[13], 0));
    glLoadIdentity();
    gluPickMatrix(50, 50, 0, 10, vp);   /* an empty region: nothing changes */
    glGetDoublev(GL_MODELVIEW_MATRIX, m);
    CHECK(CLOSE(m[0], 1) && CLOSE(m[5], 1));
    glMatrixMode(GL_PROJECTION); glLoadIdentity(); glMatrixMode(GL_MODELVIEW); glLoadIdentity();
}

/* ---- mipmaps and scaling */
static void test_no_context(void);
static void test_mipmaps(HDC dc)
{
    static BYTE img[64 * 16 * 4], out[16 * 4];
    for (int i = 0; i < 64 * 16; i++) { BYTE c = ((i % 64) + (i / 64)) & 1 ? 255 : 0; img[4*i] = img[4*i+1] = img[4*i+2] = c; img[4*i+3] = 255; }
    GLuint tex; glGenTextures(1, &tex); glBindTexture(GL_TEXTURE_2D, tex);
    CHECK(gluBuild2DMipmaps(GL_TEXTURE_2D, GL_RGBA, 64, 16, GL_RGBA, GL_UNSIGNED_BYTE, img) == 0);
    static const int ew[] = { 64, 32, 16, 8, 4, 2, 1 }, eh[] = { 16, 8, 4, 2, 1, 1, 1 };
    for (int l = 0; l < 7; l++) {
        GLint w = -1, h = -1;
        glGetTexLevelParameteriv(GL_TEXTURE_2D, l, GL_TEXTURE_WIDTH, &w);
        glGetTexLevelParameteriv(GL_TEXTURE_2D, l, GL_TEXTURE_HEIGHT, &h);
        if (w != ew[l] || h != eh[l]) printf("level %d: %dx%d\n", l, w, h);
        CHECK(w == ew[l] && h == eh[l]);
    }
    GLint w = -1;
    glGetTexLevelParameteriv(GL_TEXTURE_2D, 7, GL_TEXTURE_WIDTH, &w);
    CHECK(w == 0);
    /* level 1 averages the checkerboard to grey */
    static BYTE lvl1[32 * 8 * 4];
    glGetTexImage(GL_TEXTURE_2D, 1, GL_RGBA, GL_UNSIGNED_BYTE, lvl1);
    CHECK(lvl1[0] >= 126 && lvl1[0] <= 129 && lvl1[3] == 255);

    /* a non-power-of-two image becomes the nearest power of two (100 -> 128, 3 -> 4) */
    static BYTE odd[100 * 3 * 4];
    CHECK(gluBuild2DMipmaps(GL_TEXTURE_2D, 4, 100, 3, GL_RGBA, GL_UNSIGNED_BYTE, odd) == 0);
    GLint h = -1; w = -1;
    glGetTexLevelParameteriv(GL_TEXTURE_2D, 0, GL_TEXTURE_WIDTH, &w);
    glGetTexLevelParameteriv(GL_TEXTURE_2D, 0, GL_TEXTURE_HEIGHT, &h);
    CHECK(w == 128 && h == 4);
    CHECK(gluBuild1DMipmaps(GL_TEXTURE_1D, GL_RGBA, 64, GL_RGBA, GL_UNSIGNED_BYTE, img) == 0);
    glGetTexLevelParameteriv(GL_TEXTURE_1D, 6, GL_TEXTURE_WIDTH, &w);
    CHECK(w == 1);

    /* errors */
    CHECK(gluBuild2DMipmaps(GL_TEXTURE_2D, GL_RGBA, 0, 16, GL_RGBA, GL_UNSIGNED_BYTE, img) == GLU_INVALID_VALUE);
    CHECK(gluBuild2DMipmaps(GL_TEXTURE_2D, GL_RGBA, 64, -1, GL_RGBA, GL_UNSIGNED_BYTE, img) == GLU_INVALID_VALUE);
    CHECK(gluBuild2DMipmaps(GL_TEXTURE_2D, GL_RGBA, 64, 16, 42, GL_UNSIGNED_BYTE, img) == GLU_INVALID_ENUM);
    CHECK(gluBuild2DMipmaps(GL_TEXTURE_2D, GL_RGBA, 64, 16, GL_RGBA, 42, img) == GLU_INVALID_ENUM);
    CHECK(gluBuild1DMipmaps(GL_TEXTURE_1D, GL_RGBA, 0, GL_RGBA, GL_UNSIGNED_BYTE, img) == GLU_INVALID_VALUE);

    /* gluScaleImage: 4x4 checkerboard -> 2x2 grey; Windows' results from Wine's tests */
    static const BYTE white[4] = { 255, 255, 255, 255 };
    memset(out, 0, sizeof out);
    CHECK(gluScaleImage(GL_RGBA, 1, 1, GL_UNSIGNED_BYTE, white, 2, 2, GL_UNSIGNED_BYTE, out) == 0);
    CHECK(!memcmp(out, white, 4) && !memcmp(out + 12, white, 4));
    CHECK(gluScaleImage(GL_RGBA, 64, 16, GL_UNSIGNED_BYTE, img, 2, 2, GL_UNSIGNED_BYTE, out) == 0);
    CHECK(out[0] >= 126 && out[0] <= 129);
    CHECK(gluScaleImage(GL_RGBA, 0, 0, GL_UNSIGNED_BYTE, img, 2, 2, GL_UNSIGNED_BYTE, out) == 0);
    CHECK(gluScaleImage(GL_RGBA, -1, 1, GL_UNSIGNED_BYTE, img, 2, 2, GL_UNSIGNED_BYTE, out) == GLU_INVALID_VALUE);
    CHECK(gluScaleImage(~0u, 1, 1, GL_UNSIGNED_BYTE, img, 2, 2, GL_UNSIGNED_BYTE, out) == GLU_INVALID_ENUM);
    CHECK(gluScaleImage(GL_RGBA, 1, 1, ~0u, img, 2, 2, GL_UNSIGNED_BYTE, out) == GLU_INVALID_ENUM);
    CHECK(gluScaleImage(GL_RGBA, 1, 1, 0x8032 /* GL_UNSIGNED_BYTE_3_3_2 */, img, 2, 2, GL_UNSIGNED_BYTE, out) == GLU_INVALID_ENUM);
    HGLRC rc = wglGetCurrentContext();
    wglMakeCurrent(dc, NULL);
    CHECK(gluScaleImage(GL_RGBA, 1, 1, GL_UNSIGNED_BYTE, white, 2, 2, GL_UNSIGNED_BYTE, out) == GL_OUT_OF_MEMORY);
    CHECK(gluBuild1DMipmaps(GL_TEXTURE_1D, GL_RGBA, 1, GL_RGBA, GL_UNSIGNED_BYTE, white) == GL_OUT_OF_MEMORY);
    CHECK(gluBuild2DMipmaps(GL_TEXTURE_2D, GL_RGBA, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, white) == GL_OUT_OF_MEMORY);
    test_no_context();   /* the same with opengl32 started, no context current */
    wglMakeCurrent(dc, rc);
    glDeleteTextures(1, &tex);
}

/* ---- no context: GL calls are no-ops (before any WGL call: opengl32's slots are not bound yet) */
static void test_no_context(void)
{
    static const GLubyte px[16] = {0};
    CHECK(glGetString(GL_VERSION) == NULL);
    CHECK(glGetError() == GL_NO_ERROR);
    glBegin(GL_TRIANGLES); glVertex3f(0, 0, 0); glEnd();
    gluPerspective(60, 1, 1, 10);
    gluLookAt(0, 0, 1, 0, 0, 0, 0, 1, 0);
    gluOrtho2D(0, 1, 0, 1);
    GLint vp[4] = { 0, 0, 2, 2 };
    gluPickMatrix(1, 1, 1, 1, vp);
    GLUquadric *q = gluNewQuadric();
    CHECK(q != NULL);
    gluSphere(q, 1, 8, 4); gluCylinder(q, 1, 1, 1, 8, 2); gluDisk(q, 0, 1, 8, 2); gluPartialDisk(q, 0, 1, 8, 2, 0, 90);
    gluDeleteQuadric(q);
    GLUtesselator *t = gluNewTess();   /* no callbacks: GLU's own glBegin/glVertex */
    CHECK(t != NULL);
    GLdouble v[3][3] = { { 0, 0, 0 }, { 1, 0, 0 }, { 0, 1, 0 } };
    gluTessBeginPolygon(t, NULL); gluTessBeginContour(t);
    for (int i = 0; i < 3; i++) gluTessVertex(t, v[i], v[i]);
    gluTessEndContour(t); gluTessEndPolygon(t);
    gluDeleteTess(t);
    GLUnurbs *n = gluNewNurbsRenderer();
    GLfloat knots[4] = { 0, 0, 1, 1 }, ctl[6] = { 0, 0, 0, 1, 1, 0 };
    gluBeginCurve(n); gluNurbsCurve(n, 4, knots, 3, ctl, 2, GL_MAP1_VERTEX_3); gluEndCurve(n);
    gluDeleteNurbsRenderer(n);
    CHECK(gluBuild1DMipmaps(GL_TEXTURE_1D, GL_RGBA, 4, GL_RGBA, GL_UNSIGNED_BYTE, px) == GL_OUT_OF_MEMORY);
    CHECK(gluBuild2DMipmaps(GL_TEXTURE_2D, GL_RGBA, 2, 2, GL_RGBA, GL_UNSIGNED_BYTE, px) == GL_OUT_OF_MEMORY);
}

/* ---- NURBS */
static GLenum n_err;
static void CALLBACK nerr(GLenum e) { if (!n_err) n_err = e; }   /* the first one */
static void test_nurbs(void)
{
    GLUnurbs *nb = gluNewNurbsRenderer();
    CHECK(nb != NULL);
    if (!nb) return;
    gluNurbsCallback(nb, GLU_ERROR, (void (CALLBACK *)())nerr);
    GLfloat v = 0;
    gluGetNurbsProperty(nb, GLU_SAMPLING_TOLERANCE, &v); CHECK(v == 50.0f);
    gluGetNurbsProperty(nb, GLU_DISPLAY_MODE, &v); CHECK(v == GLU_FILL);
    gluGetNurbsProperty(nb, GLU_AUTO_LOAD_MATRIX, &v); CHECK(v == GL_TRUE);
    gluGetNurbsProperty(nb, GLU_CULLING, &v); CHECK(v == GL_FALSE);
    gluNurbsProperty(nb, GLU_SAMPLING_TOLERANCE, 10.0f);
    gluGetNurbsProperty(nb, GLU_SAMPLING_TOLERANCE, &v); CHECK(v == 10.0f);

    /* a cubic Bezier curve: a line strip from the first to the last control point */
    GLfloat knots[8] = { 0, 0, 0, 0, 1, 1, 1, 1 };
    GLfloat ctl[4][3] = { {-1,-1,0}, {-0.5f,1,0}, {0.5f,-1,0}, {1,1,0} };
    GLint vp[4]; glGetIntegerv(GL_VIEWPORT, vp);
    feedback_begin();
    gluBeginCurve(nb);
    gluNurbsCurve(nb, 8, knots, 3, &ctl[0][0], 4, GL_MAP1_VERTEX_3);
    gluEndCurve(nb);
    GLint n = glRenderMode(GL_RENDER);
    int lines = count_tokens(n, GL_LINE_TOKEN);
    CHECK(n_err == 0 && lines >= 3);
    /* the first vertex is control point 0 in window coordinates (ortho -2..2) */
    CHECK(n > 0 && fabs(fb[1] - (vp[0] + vp[2] * 0.25)) < 0.5 && fabs(fb[2] - (vp[1] + vp[3] * 0.25)) < 0.5);

    /* a bicubic patch, then the same with a trim loop */
    GLfloat sk[8] = { 0, 0, 0, 0, 1, 1, 1, 1 }, sctl[4][4][3];
    for (int i = 0; i < 4; i++) for (int j = 0; j < 4; j++) { sctl[i][j][0] = -1 + i * 2 / 3.0f; sctl[i][j][1] = -1 + j * 2 / 3.0f; sctl[i][j][2] = (i == 1 || i == 2) && (j == 1 || j == 2) ? 0.5f : 0; }
    feedback_begin();
    gluBeginSurface(nb);
    gluNurbsSurface(nb, 8, sk, 8, sk, 4 * 3, 3, &sctl[0][0][0], 4, 4, GL_MAP2_VERTEX_3);
    gluEndSurface(nb);
    n = glRenderMode(GL_RENDER);
    int untrimmed = count_tokens(n, GL_POLYGON_TOKEN);
    CHECK(n_err == 0 && untrimmed > 0);
    GLfloat outer[5][2] = { {0,0}, {1,0}, {1,1}, {0,1}, {0,0} };
    GLfloat inner[5][2] = { {0.25f,0.25f}, {0.25f,0.75f}, {0.75f,0.75f}, {0.75f,0.25f}, {0.25f,0.25f} };
    feedback_begin();
    gluBeginSurface(nb);
    gluNurbsSurface(nb, 8, sk, 8, sk, 4 * 3, 3, &sctl[0][0][0], 4, 4, GL_MAP2_VERTEX_3);
    gluBeginTrim(nb); gluPwlCurve(nb, 5, &outer[0][0], 2, GLU_MAP1_TRIM_2); gluEndTrim(nb);
    gluBeginTrim(nb); gluPwlCurve(nb, 5, &inner[0][0], 2, GLU_MAP1_TRIM_2); gluEndTrim(nb);
    gluEndSurface(nb);
    n = glRenderMode(GL_RENDER);
    CHECK(n_err == 0 && count_tokens(n, GL_POLYGON_TOKEN) > 0);

    /* errors through the callback, nothing drawn */
    gluEndCurve(nb);   /* no gluBeginCurve */
    CHECK(n_err == GLU_NURBS_ERROR7);
    n_err = 0;
    gluBeginCurve(nb);
    gluNurbsCurve(nb, 8, knots, 3, &ctl[0][0], 0, GL_MAP1_VERTEX_3);   /* order 0 */
    gluEndCurve(nb);
    CHECK(n_err == GLU_NURBS_ERROR1);
    n_err = 0;
    gluNurbsCallback(nb, 42, NULL);
    CHECK(n_err == GLU_INVALID_ENUM);
    n_err = 0;
    gluNurbsProperty(nb, 42, 1.0f);
    CHECK(n_err == GLU_INVALID_ENUM);
    n_err = 0;
    gluGetNurbsProperty(nb, 42, &v);
    CHECK(n_err == GLU_INVALID_ENUM);
    n_err = 0;
    gluNurbsProperty(nb, GLU_DISPLAY_MODE, 42.0f);
    CHECK(n_err == GLU_INVALID_VALUE);
    GLfloat mv[16] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1 };
    gluLoadSamplingMatrices(nb, mv, mv, vp);
    gluDeleteNurbsRenderer(nb);
    CHECK(glGetError() == GL_NO_ERROR);
}

static const char *const exports[] = {
    "gluBeginCurve", "gluBeginPolygon", "gluBeginSurface", "gluBeginTrim", "gluBuild1DMipmaps", "gluBuild2DMipmaps",
    "gluCheckExtension", "gluCylinder", "gluDeleteNurbsRenderer", "gluDeleteQuadric", "gluDeleteTess", "gluDisk",
    "gluEndCurve", "gluEndPolygon", "gluEndSurface", "gluEndTrim", "gluErrorString", "gluErrorUnicodeStringEXT",
    "gluGetNurbsProperty", "gluGetString", "gluGetTessProperty", "gluLoadSamplingMatrices", "gluLookAt",
    "gluNewNurbsRenderer", "gluNewQuadric", "gluNewTess", "gluNextContour", "gluNurbsCallback", "gluNurbsCurve",
    "gluNurbsProperty", "gluNurbsSurface", "gluOrtho2D", "gluPartialDisk", "gluPerspective", "gluPickMatrix",
    "gluProject", "gluPwlCurve", "gluQuadricCallback", "gluQuadricDrawStyle", "gluQuadricNormals",
    "gluQuadricOrientation", "gluQuadricTexture", "gluScaleImage", "gluSphere", "gluTessBeginContour",
    "gluTessBeginPolygon", "gluTessCallback", "gluTessEndContour", "gluTessEndPolygon", "gluTessNormal",
    "gluTessProperty", "gluTessVertex", "gluUnProject",
};

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE m = GetModuleHandleA("glu32.dll");
    CHECK(m != NULL);
    for (size_t i = 0; i < sizeof exports / sizeof exports[0]; i++)
        if (!GetProcAddress(m, exports[i])) { printf("missing %s\n", exports[i]); fails++; }
    test_no_context();
    test_strings();
    test_project();
    test_tess();
    HDC dc = make_context();
    CHECK(dc != NULL);
    if (dc) {
        test_matrices();
        test_quadrics();
        test_mipmaps(dc);
        test_nurbs();
    }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("GLU OK\n");
    return 0;
}
