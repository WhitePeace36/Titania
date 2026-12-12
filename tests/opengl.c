/* OpenGL through opengl32.dll/WGL: pixel formats, legacy and core contexts, rendering and read-back,
 * buffer objects, debug callbacks, shared lists, font display lists, swap control and pacing.
 * Headless it renders into pbuffers; on Wayland into the window. "opengl.exe bench" times thunks. */
#include <windows.h>
#include <GL/gl.h>
#include <GL/glext.h>
#include <GL/wglext.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static PFNWGLGETEXTENSIONSSTRINGARBPROC pGetExt;
static PFNWGLCREATECONTEXTATTRIBSARBPROC pCreateAttribs;
static PFNWGLCHOOSEPIXELFORMATARBPROC pChooseARB;
static PFNWGLGETPIXELFORMATATTRIBIVARBPROC pAttribiv;
static PFNWGLSWAPINTERVALEXTPROC pSwapInterval;
static PFNGLGENBUFFERSPROC pGenBuffers;
static PFNGLBINDBUFFERPROC pBindBuffer;
static PFNGLBUFFERDATAPROC pBufferData;
static PFNGLGETBUFFERSUBDATAPROC pGetBufferSubData;
static PFNGLDELETEBUFFERSPROC pDeleteBuffers;
static PFNGLDEBUGMESSAGECALLBACKPROC pDebugCallback;
static PFNGLDEBUGMESSAGEINSERTPROC pDebugInsert;

static HWND make_window(const char *title)
{
    HWND h = CreateWindowExA(0, "TitaniaGL", title, WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 256, 256, NULL, NULL, GetModuleHandleA(NULL), NULL);
    MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
    return h;
}
static void pump(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }

struct gl_race_ctx { HDC dc; HGLRC rc; int interval; volatile LONG ready, stop; };
static DWORD WINAPI gl_swap_race_thread(void *arg)
{
    struct gl_race_ctx *c = (struct gl_race_ctx *)arg;
    if (!wglMakeCurrent(c->dc, c->rc)) { InterlockedExchange(&c->ready, 1); return 1; }
    BOOL (WINAPI *si)(int) = (BOOL (WINAPI *)(int))wglGetProcAddress("wglSwapIntervalEXT");
    if (si) si(c->interval);
    InterlockedExchange(&c->ready, 1);
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        glClearColor(0.1f, 0.2f, 0.3f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        if (!SwapBuffers(c->dc)) break;
    }
    wglMakeCurrent(NULL, NULL);
    return 0;
}

static volatile LONG dbg_calls; static const void *dbg_user; static char dbg_msg[64];
static void APIENTRY on_debug(GLenum src, GLenum type, GLuint id, GLenum sev, GLsizei len, const GLchar *msg, const void *user)
{
    (void)src; (void)type; (void)sev; (void)len;
    if (id == 4242) { dbg_user = user; lstrcpynA(dbg_msg, msg, sizeof dbg_msg); InterlockedIncrement(&dbg_calls); }
}

static int pixel_is(int x, int y, BYTE r, BYTE g, BYTE b)
{
    BYTE px[4] = {0};
    glReadPixels(x, y, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
    return abs(px[0] - r) < 3 && abs(px[1] - g) < 3 && abs(px[2] - b) < 3;
}

static void bench(HDC dc)
{
    /* thunk cost: a cheap state call, many times */
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    const int N = 10000000;
    QueryPerformanceCounter(&a);
    for (int i = 0; i < N; i++) glColor4ub((GLubyte)i, 0, 0, 255);
    QueryPerformanceCounter(&b);
    printf("glColor4ub: %.1f ns/call\n", (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / N);
    QueryPerformanceCounter(&a);
    for (int i = 0; i < N; i++) glIsEnabled(GL_BLEND);
    QueryPerformanceCounter(&b);
    printf("glIsEnabled: %.1f ns/call\n", (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / N);
    (void)dc;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    WNDCLASSA wc = {0}; wc.style = CS_OWNDC; wc.lpfnWndProc = DefWindowProcA; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "TitaniaGL";
    RegisterClassA(&wc);
    HWND w = make_window("gl legacy");
    HDC dc = GetDC(w);

    /* ---- pixel formats */
    PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    pfd.cDepthBits = 24; pfd.cStencilBits = 8;
    int count = DescribePixelFormat(dc, 1, 0, NULL);
    CHECK(count > 0);
    int fmt = ChoosePixelFormat(dc, &pfd);
    CHECK(fmt > 0);
    PIXELFORMATDESCRIPTOR got;
    CHECK(DescribePixelFormat(dc, fmt, sizeof got, &got) == count);
    CHECK((got.dwFlags & (PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER)) == (PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER));
    CHECK(got.cColorBits == 32 && got.cDepthBits >= 24 && got.cStencilBits >= 8 && got.iPixelType == PFD_TYPE_RGBA);
    SetLastError(0xdeadbeef);
    CHECK(GetPixelFormat(dc) == 0 && GetLastError() == 0xdeadbeef);   /* none yet: the last error untouched */
    /* no context before the window has a pixel format; an index past the list is a bad parameter */
    SetLastError(0xdeadbeef);
    CHECK(wglCreateContext(dc) == NULL && GetLastError() == ERROR_INVALID_PIXEL_FORMAT);
    SetLastError(0xdeadbeef);
    CHECK(!SetPixelFormat(dc, 0x7fffffff, &got) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(SetPixelFormat(dc, fmt, &got));
    CHECK(GetPixelFormat(dc) == fmt);
    CHECK(SetPixelFormat(dc, fmt, &got));   /* the same again: fine */
    if (count > 1) CHECK(!SetPixelFormat(dc, fmt == 1 ? 2 : 1, &got));

    /* ---- legacy context: immediate mode, read-back */
    CHECK(wglGetCurrentContext() == NULL);
    HGLRC rc = wglCreateContext(dc);
    CHECK(rc != NULL);
    CHECK(wglMakeCurrent(dc, rc));
    CHECK(wglGetCurrentContext() == rc && wglGetCurrentDC() == dc);
    const char *ver = (const char *)glGetString(GL_VERSION), *ren = (const char *)glGetString(GL_RENDERER);
    CHECK(ver && ren);
    printf("GL_VERSION %s\nGL_RENDERER %s\n", ver ? ver : "?", ren ? ren : "?");
    if (argc > 1 && !strcmp(argv[1], "bench")) { bench(dc); wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); return 0; }
    if (argc > 1 && !strcmp(argv[1], "present")) {   /* for the runner's screenshot: 3 s of sky blue */
        DWORD end = GetTickCount() + 3000; int frames = 0;
        while (GetTickCount() < end) { glClearColor(0, 0.5f, 1, 1); glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc); pump(); frames++; }
        printf("%d frames\nOPENGL PRESENT OK\n", frames);
        wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); return 0;
    }
    if (argc > 1 && !strcmp(argv[1], "childshot")) {
        /* BDO Run 8 visual check: 200x200 white WS_POPUP parent + 200x200 WS_CHILD|WS_BORDER blue GL child */
        wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); ReleaseDC(w, dc); DestroyWindow(w);
        HWND p = CreateWindowExA(0, "TitaniaGL", "gl childshot", WS_POPUP | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
        HWND c = CreateWindowExA(0, "TitaniaGL", "", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN | WS_BORDER,
                                 0, 0, 200, 200, p, NULL, GetModuleHandleA(NULL), NULL);
        pump();
        HDC pdc = GetDC(p); RECT pr = { 0, 0, 200, 200 };
        FillRect(pdc, &pr, (HBRUSH)GetStockObject(WHITE_BRUSH));
        ReleaseDC(p, pdc);
        HDC cdc = GetDC(c);
        PIXELFORMATDESCRIPTOR cpfd = { sizeof cpfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        int cfmt = ChoosePixelFormat(cdc, &cpfd);
        SetPixelFormat(cdc, cfmt, &cpfd);
        HGLRC crc = wglCreateContext(cdc);
        wglMakeCurrent(cdc, crc);
        DWORD end = GetTickCount() + 2000;
        while (GetTickCount() < end) {
            glViewport(0, 0, 198, 198);
            glClearColor(0, 0.5f, 1, 1); glClear(GL_COLOR_BUFFER_BIT);
            SwapBuffers(cdc); pump();
        }
        wglMakeCurrent(NULL, NULL); wglDeleteContext(crc); ReleaseDC(c, cdc); DestroyWindow(p);
        printf("OPENGL CHILDSHOT OK\n");
        return 0;
    }
    glViewport(0, 0, 256, 256);
    glClearColor(1, 0, 0, 1);
    glClear(GL_COLOR_BUFFER_BIT);
    CHECK(pixel_is(10, 10, 255, 0, 0));
    glMatrixMode(GL_PROJECTION); glLoadIdentity(); glMatrixMode(GL_MODELVIEW); glLoadIdentity();
    glColor3f(0, 1, 0);
    glBegin(GL_QUADS); glVertex2f(-0.5f, -0.5f); glVertex2f(0.5f, -0.5f); glVertex2f(0.5f, 0.5f); glVertex2f(-0.5f, 0.5f); glEnd();
    CHECK(pixel_is(128, 128, 0, 255, 0) && pixel_is(10, 10, 255, 0, 0));
    CHECK(glGetError() == GL_NO_ERROR);
    /* GL 1.1 functions come from GetProcAddress; extensions from wglGetProcAddress */
    HMODULE gl = GetModuleHandleA("opengl32.dll");
    CHECK(gl && GetProcAddress(gl, "glClear") && !GetProcAddress(gl, "glGenBuffers"));
    pGetExt = (PFNWGLGETEXTENSIONSSTRINGARBPROC)wglGetProcAddress("wglGetExtensionsStringARB");
    CHECK(pGetExt && strstr(pGetExt(dc), "WGL_ARB_create_context_profile") && strstr(pGetExt(dc), "WGL_EXT_swap_control"));
    SetLastError(0xdeadbeef);
    CHECK(wglGetProcAddress("glNoSuchFunctionTitania") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND);
    pCreateAttribs = (PFNWGLCREATECONTEXTATTRIBSARBPROC)wglGetProcAddress("wglCreateContextAttribsARB");
    pChooseARB = (PFNWGLCHOOSEPIXELFORMATARBPROC)wglGetProcAddress("wglChoosePixelFormatARB");
    pAttribiv = (PFNWGLGETPIXELFORMATATTRIBIVARBPROC)wglGetProcAddress("wglGetPixelFormatAttribivARB");
    pSwapInterval = (PFNWGLSWAPINTERVALEXTPROC)wglGetProcAddress("wglSwapIntervalEXT");
    CHECK(pCreateAttribs && pChooseARB && pAttribiv && pSwapInterval);

    /* ---- layer planes: no pixel format has overlay or underlay planes (bReserved 0), so every plane call
     * fails: nothing to describe, no palette; a DC without a pixel format reports that first */
    {
        PIXELFORMATDESCRIPTOR pd; LAYERPLANEDESCRIPTOR lp; COLORREF pal[4] = { 0 };
        int fmt = GetPixelFormat(dc);
        CHECK(fmt && DescribePixelFormat(dc, fmt, sizeof pd, &pd) && pd.bReserved == 0);
        SetLastError(0xdeadbeef);
        CHECK(!wglDescribeLayerPlane(dc, fmt, 1, sizeof lp, &lp) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(!wglDescribeLayerPlane(dc, fmt, -1, sizeof lp, &lp) && !wglDescribeLayerPlane(dc, fmt, 0, sizeof lp, &lp));
        CHECK(!wglDescribeLayerPlane(dc, 0, 1, sizeof lp, &lp) && !wglDescribeLayerPlane(dc, fmt, 1, 0, NULL));
        SetLastError(0xdeadbeef);
        CHECK(wglGetLayerPaletteEntries(dc, 1, 0, 4, pal) == 0 && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(wglSetLayerPaletteEntries(dc, 1, 0, 4, pal) == 0 && wglSetLayerPaletteEntries(dc, -1, 0, 4, pal) == 0);
        CHECK(!wglRealizeLayerPalette(dc, 1, TRUE) && !wglRealizeLayerPalette(dc, 1, FALSE));
        HDC mem = CreateCompatibleDC(NULL);   /* no pixel format */
        SetLastError(0xdeadbeef);
        CHECK(wglGetLayerPaletteEntries(mem, 1, 0, 4, pal) == 0 && GetLastError() == ERROR_INVALID_PIXEL_FORMAT);
        SetLastError(0xdeadbeef);
        CHECK(!wglRealizeLayerPalette(mem, 1, TRUE) && GetLastError() == ERROR_INVALID_PIXEL_FORMAT);
        DeleteDC(mem);
    }

    /* ---- font display lists */
    SelectObject(dc, GetStockObject(SYSTEM_FONT));
    CHECK(wglUseFontBitmapsA(dc, 32, 96, 1000));
    CHECK(glIsList(1000 + 'A' - 32));
    glColor3f(1, 1, 1); glRasterPos2f(-0.9f, -0.9f); glListBase(1000 - 32); glCallLists(5, GL_UNSIGNED_BYTE, "TITAN");
    CHECK(glGetError() == GL_NO_ERROR);

    /* ---- shared lists: recreated before first use */
    HGLRC rc2 = wglCreateContext(dc);
    CHECK(rc2 && wglShareLists(rc, rc2));
    GLuint tex; glGenTextures(1, &tex); glBindTexture(GL_TEXTURE_2D, tex);
    CHECK(wglMakeCurrent(dc, rc2));
    CHECK(glIsTexture(tex));
    CHECK(!wglShareLists(rc, rc2));   /* in use now */
    CHECK(wglMakeCurrent(dc, rc));
    CHECK(wglDeleteContext(rc2));

    /* ---- Proton's texture -> dmabuf export (when the host EGL can export); GetProcAddress resolves the names only for
     * Proton's modules (run_tests.sh: TITANIA_WINE_DLLS), tests/presentation.c checks an ordinary program gets none */
    {
        HMODULE gl = GetModuleHandleA("opengl32.dll");
        BOOL (WINAPI *supported)(void) = (BOOL (WINAPI *)(void))GetProcAddress(gl, "wglWineDmaBufExportSupportedWINE");
        BOOL (WINAPI *export_)(GLuint, GLenum, void *, int *) = (BOOL (WINAPI *)(GLuint, GLenum, void *, int *))GetProcAddress(gl, "wglWineExportDmaBufWINE");
        void (WINAPI *close_)(int) = (void (WINAPI *)(int))GetProcAddress(gl, "wglWineCloseDmaBufWINE");
        CHECK(supported && export_ && close_);
        if (supported && supported()) {
            struct wgl_dmabuf_desc_t { UINT fourcc, stride, offset; unsigned long long modifier; } d;
            _Static_assert(sizeof(struct wgl_dmabuf_desc_t) == 24 &&
                           __builtin_offsetof(struct wgl_dmabuf_desc_t, modifier) == 16, "wgl_dmabuf_desc ABI");
            memset(&d, 0xA5, sizeof d);
            int fd = -1;
            GLuint t; glGenTextures(1, &t); glBindTexture(GL_TEXTURE_2D, t);
            CHECK(!export_(t, GL_TEXTURE_2D, &d, &fd) && fd == -1);                         /* no storage yet: nothing to export */
            glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, 64, 32, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
            CHECK(!export_(t, 0x84F5 /* GL_TEXTURE_RECTANGLE */, &d, &fd));
            CHECK(export_(t, GL_TEXTURE_2D, &d, &fd) && fd >= 0 && d.fourcc && d.stride >= 64 * 4);
            /* padding bytes 12..15 stay untouched (bug on i386: modifier was written at offset 12 instead of 16) */
            { const unsigned char *p = (const unsigned char *)&d; CHECK(p[12] == 0xA5 && p[13] == 0xA5 && p[14] == 0xA5 && p[15] == 0xA5); }
            if (fd >= 0) close_(fd);
            glDeleteTextures(1, &t);
            printf("dmabuf export: fourcc %08x stride %u\n", d.fourcc, d.stride);
        } else printf("dmabuf export: not supported by this EGL\n");
    }

    /* ---- pixel format attributes, multisample */
    int qa[] = { WGL_NUMBER_PIXEL_FORMATS_ARB, WGL_DEPTH_BITS_ARB, WGL_DOUBLE_BUFFER_ARB, WGL_ACCELERATION_ARB }, qv[4];
    CHECK(pAttribiv(dc, fmt, 0, 4, qa, qv) && qv[0] == count && qv[1] >= 24 && qv[2] == 1 && qv[3] == WGL_FULL_ACCELERATION_ARB);
    int ms_attr[] = { WGL_DRAW_TO_WINDOW_ARB, 1, WGL_SUPPORT_OPENGL_ARB, 1, WGL_DOUBLE_BUFFER_ARB, 1, WGL_PIXEL_TYPE_ARB, WGL_TYPE_RGBA_ARB,
                      WGL_COLOR_BITS_ARB, 24, WGL_DEPTH_BITS_ARB, 24, WGL_SAMPLE_BUFFERS_ARB, 1, WGL_SAMPLES_ARB, 4, 0 };
    int msf[8]; UINT nms = 0;
    CHECK(pChooseARB(dc, ms_attr, NULL, 8, msf, &nms));
    if (nms) {
        int sa[] = { WGL_SAMPLES_ARB }, sv;
        CHECK(pAttribiv(dc, msf[0], 0, 1, sa, &sv) && sv == 4);
        HWND w3 = make_window("gl msaa"); HDC dc3 = GetDC(w3);
        PIXELFORMATDESCRIPTOR p3; DescribePixelFormat(dc3, msf[0], sizeof p3, &p3);
        CHECK(SetPixelFormat(dc3, msf[0], &p3));
        HGLRC rc3 = wglCreateContext(dc3);
        CHECK(rc3 && wglMakeCurrent(dc3, rc3));
        GLint samples = 0; glGetIntegerv(GL_SAMPLES, &samples);
        CHECK(samples == 4);
        wglMakeCurrent(NULL, NULL); wglDeleteContext(rc3); ReleaseDC(w3, dc3); DestroyWindow(w3);
        CHECK(wglMakeCurrent(dc, rc));
    } else printf("no 4x multisample format (driver)\n");
    int none_attr[] = { WGL_SAMPLES_ARB, 64, 0 };
    CHECK(pChooseARB(dc, none_attr, NULL, 8, msf, &nms) && nms == 0);

    /* ---- core profile 3.3: buffers; debug context 4.3: callback trampoline */
    int core[] = { WGL_CONTEXT_MAJOR_VERSION_ARB, 3, WGL_CONTEXT_MINOR_VERSION_ARB, 3, WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB, 0 };
    HGLRC cc = pCreateAttribs(dc, NULL, core);
    CHECK(cc != NULL);
    CHECK(wglMakeCurrent(dc, cc));
    GLint maj = 0, mask = 0; glGetIntegerv(GL_MAJOR_VERSION, &maj); glGetIntegerv(GL_CONTEXT_PROFILE_MASK, &mask);
    CHECK(maj >= 3 && (mask & GL_CONTEXT_CORE_PROFILE_BIT));
    pGenBuffers = (PFNGLGENBUFFERSPROC)wglGetProcAddress("glGenBuffers");
    pBindBuffer = (PFNGLBINDBUFFERPROC)wglGetProcAddress("glBindBuffer");
    pBufferData = (PFNGLBUFFERDATAPROC)wglGetProcAddress("glBufferData");
    pGetBufferSubData = (PFNGLGETBUFFERSUBDATAPROC)wglGetProcAddress("glGetBufferSubData");
    pDeleteBuffers = (PFNGLDELETEBUFFERSPROC)wglGetProcAddress("glDeleteBuffers");
    CHECK(pGenBuffers && pBindBuffer && pBufferData && pGetBufferSubData && pDeleteBuffers);
    if (pGenBuffers && pGetBufferSubData) {
        GLuint b; float in[4] = { 1.5f, -2.25f, 3.0f, 1e9f }, out[4] = {0};
        pGenBuffers(1, &b); pBindBuffer(GL_ARRAY_BUFFER, b); pBufferData(GL_ARRAY_BUFFER, sizeof in, in, GL_STATIC_DRAW);
        pGetBufferSubData(GL_ARRAY_BUFFER, 0, sizeof out, out);
        CHECK(!memcmp(in, out, sizeof in));
        pDeleteBuffers(1, &b);
    }
    glClearColor(0, 0, 1, 1); glClear(GL_COLOR_BUFFER_BIT);
    CHECK(pixel_is(20, 20, 0, 0, 255));
    /* regression: "#extension" after code compiles, like on Windows drivers (Unigine Heaven's shaders
     * failed with "#extension directive is not allowed in the middle of a shader" on Mesa) */
    {
        GLuint (APIENTRY *pCreateShader)(GLenum) = (void *)wglGetProcAddress("glCreateShader");
        void (APIENTRY *pShaderSource)(GLuint, GLsizei, const char *const *, const GLint *) = (void *)wglGetProcAddress("glShaderSource");
        void (APIENTRY *pCompileShader)(GLuint) = (void *)wglGetProcAddress("glCompileShader");
        void (APIENTRY *pGetShaderiv)(GLuint, GLenum, GLint *) = (void *)wglGetProcAddress("glGetShaderiv");
        void (APIENTRY *pDeleteShader)(GLuint) = (void *)wglGetProcAddress("glDeleteShader");
        CHECK(pCreateShader && pShaderSource && pCompileShader && pGetShaderiv && pDeleteShader);
        if (pCreateShader && pShaderSource && pCompileShader && pGetShaderiv && pDeleteShader) {
            static const char *mid = "#version 330 core\nout vec4 c;\nfloat half_of(float x) { return x * 0.5; }\n"
                                     "#extension GL_ARB_gpu_shader5 : enable\nvoid main() { c = vec4(half_of(1.0)); }\n";
            static const char *broken = "#version 330 core\nout vec4 c;\nvoid main() { c = undefined_thing; }\n";
            GLint ok = 0;
            GLuint s = pCreateShader(GL_FRAGMENT_SHADER);
            pShaderSource(s, 1, &mid, NULL); pCompileShader(s); pGetShaderiv(s, GL_COMPILE_STATUS, &ok);
            CHECK(ok == GL_TRUE);
            pShaderSource(s, 1, &broken, NULL); pCompileShader(s); pGetShaderiv(s, GL_COMPILE_STATUS, &ok);
            CHECK(ok == GL_FALSE);   /* real errors still fail */
            pDeleteShader(s);
        }
    }
    int bad[] = { WGL_CONTEXT_PROFILE_MASK_ARB, 3, 0 };
    CHECK(!pCreateAttribs(dc, NULL, bad) && GetLastError() == ERROR_INVALID_PROFILE_ARB);
    int dbg[] = { WGL_CONTEXT_MAJOR_VERSION_ARB, 4, WGL_CONTEXT_MINOR_VERSION_ARB, 3, WGL_CONTEXT_FLAGS_ARB, WGL_CONTEXT_DEBUG_BIT_ARB,
                  WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB, 0 };
    HGLRC dcx = pCreateAttribs(dc, cc, dbg);
    if (dcx) {
        CHECK(wglMakeCurrent(dc, dcx));
        pDebugCallback = (PFNGLDEBUGMESSAGECALLBACKPROC)wglGetProcAddress("glDebugMessageCallback");
        pDebugInsert = (PFNGLDEBUGMESSAGEINSERTPROC)wglGetProcAddress("glDebugMessageInsert");
        CHECK(pDebugCallback && pDebugInsert);
        if (pDebugCallback && pDebugInsert) {
            static int marker;
            glEnable(GL_DEBUG_OUTPUT); glEnable(GL_DEBUG_OUTPUT_SYNCHRONOUS);
            pDebugCallback(on_debug, &marker);
            pDebugInsert(GL_DEBUG_SOURCE_APPLICATION, GL_DEBUG_TYPE_OTHER, 4242, GL_DEBUG_SEVERITY_HIGH, -1, "hello from the app");
            glFinish();
            CHECK(dbg_calls == 1 && dbg_user == &marker && !strcmp(dbg_msg, "hello from the app"));
            pDebugCallback(NULL, NULL);
        }
        CHECK(wglMakeCurrent(dc, cc));
        CHECK(wglDeleteContext(dcx));
    } else printf("no GL 4.3 debug context (driver)\n");

    /* ---- swap control: interval 1 is paced by the compositor, 0 is not */
    CHECK(pSwapInterval(1));
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 30; i++) { glClear(GL_COLOR_BUFFER_BIT); CHECK(SwapBuffers(dc)); pump(); }
    QueryPerformanceCounter(&t1);
    double ms1 = (double)(t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart;
    CHECK(pSwapInterval(0));
    QueryPerformanceCounter(&t0);
    for (int i = 0; i < 30; i++) { glClear(GL_COLOR_BUFFER_BIT); SwapBuffers(dc); pump(); }
    QueryPerformanceCounter(&t1);
    double ms0 = (double)(t1.QuadPart - t0.QuadPart) * 1000 / f.QuadPart;
    printf("30 swaps: %.0f ms at interval 1, %.0f ms at interval 0\n", ms1, ms0);
    /* ~60 Hz where the compositor sends frame callbacks (the runner sets this for Weston; KWin's
     * virtual backend withholds them, for native clients too, and every swap then ends on the
     * 100 ms timeout instead of hanging) */
    const char *pacing = getenv("TT_GL_PACING");
    if (pacing && *pacing) CHECK(ms1 > 200 && ms1 < 2000);
    else CHECK(ms1 < 30 * 150);
    /* a resized window keeps rendering at the new size */
    SetWindowPos(w, NULL, 0, 0, 320, 200, SWP_NOMOVE | SWP_NOZORDER); pump();
    RECT cr; GetClientRect(w, &cr);
    SwapBuffers(dc);
    glViewport(0, 0, cr.right, cr.bottom); glClearColor(1, 1, 0, 1); glClear(GL_COLOR_BUFFER_BIT);
    CHECK(pixel_is(cr.right - 2, cr.bottom - 2, 255, 255, 0));
    SwapBuffers(dc);

    CHECK(wglMakeCurrent(NULL, NULL) && wglGetCurrentContext() == NULL);
    CHECK(wglDeleteContext(cc) && wglDeleteContext(rc));
    CHECK(!wglDeleteContext(rc) && GetLastError() == ERROR_INVALID_HANDLE);
    ReleaseDC(w, dc);
    DestroyWindow(w);

    /* ---- BDO hidden-window SwapBuffers (no 100 ms frame-callback stall), alpha=8 PFD,
     * swap interval > 1, and DestroyWindow while GL context is still current (no UAF) */
    {
        HWND hw = CreateWindowExA(0, "TitaniaGL", "gl hidden", WS_POPUP, 0, 0, 128, 128, NULL, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(hw != NULL);
        HDC hdc = GetDC(hw);
        PIXELFORMATDESCRIPTOR hpfd = { sizeof hpfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        hpfd.cAlphaBits = 8; hpfd.cDepthBits = 24;
        int hfmt = ChoosePixelFormat(hdc, &hpfd);
        CHECK(hfmt > 0);
        PIXELFORMATDESCRIPTOR hgot = {0};
        CHECK(DescribePixelFormat(hdc, hfmt, sizeof hgot, &hgot) > 0 && hgot.cAlphaBits >= 8);
        CHECK(SetPixelFormat(hdc, hfmt, &hgot));
        HGLRC hrc = wglCreateContext(hdc);
        CHECK(hrc && wglMakeCurrent(hdc, hrc));
        GLint abits = 0; glGetIntegerv(GL_ALPHA_BITS, &abits);
        CHECK(abits >= 8);
        int (WINAPI *pGetSwapInterval)(void) = (int (WINAPI *)(void))wglGetProcAddress("wglGetSwapIntervalEXT");
        CHECK(pGetSwapInterval != NULL);
        CHECK(pSwapInterval(1) && (!pGetSwapInterval || pGetSwapInterval() == 1));
        /* hidden window: 20 swaps at interval 1 must NOT stall on compositor frame callbacks */
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < 20; i++) {
            glClearColor(0.25f, 0.5f, 0.75f, 0.5f);
            glClear(GL_COLOR_BUFFER_BIT);
            CHECK(SwapBuffers(hdc));
        }
        QueryPerformanceCounter(&t1);
        double hidden_ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
        printf("20 hidden swaps at interval 1: %.1f ms\n", hidden_ms);
        CHECK(hidden_ms < 500.0);
        /* show window -> normal presentation resumes */
        ShowWindow(hw, SW_SHOW); pump();
        glViewport(0, 0, 128, 128);
        glClearColor(0, 1, 0, 1); glClear(GL_COLOR_BUFFER_BIT);
        CHECK(pixel_is(10, 10, 0, 255, 0));
        CHECK(SwapBuffers(hdc)); pump();
        /* interval > 1 (e.g. 2) is accepted and reported accurately */
        CHECK(pSwapInterval(2) && (!pGetSwapInterval || pGetSwapInterval() == 2));
        for (int i = 0; i < 2; i++) { glClear(GL_COLOR_BUFFER_BIT); CHECK(SwapBuffers(hdc)); pump(); }
        CHECK(pSwapInterval(0) && (!pGetSwapInterval || pGetSwapInterval() == 0));
        /* DestroyWindow while context is current: SwapBuffers must fail cleanly (no UAF) */
        CHECK(DestroyWindow(hw));
        CHECK(!SwapBuffers(hdc));
        CHECK(wglMakeCurrent(NULL, NULL) && wglGetCurrentContext() == NULL);
        CHECK(wglDeleteContext(hrc));
        ReleaseDC(hw, hdc);
    }

    /* ---- BDO Run 7 regression: SwapBuffers with no current context (CEF3 ScopedGLContext calling
     * wglMakeCurrent(NULL, NULL) before SwapBuffers) and cross-surface SwapBuffers (swapping B while A is current) */
    {
        HWND wa = CreateWindowExA(0, "TitaniaGL", "gl unbound A", WS_POPUP | WS_VISIBLE, 0, 0, 128, 128, NULL, NULL, GetModuleHandleA(NULL), NULL);
        HWND wb = CreateWindowExA(0, "TitaniaGL", "gl unbound B", WS_POPUP | WS_VISIBLE, 140, 0, 128, 128, NULL, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(wa && wb);
        pump();
        HDC dca = GetDC(wa), dcb = GetDC(wb);
        PIXELFORMATDESCRIPTOR upfd = { sizeof upfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        int fa = ChoosePixelFormat(dca, &upfd), fb = ChoosePixelFormat(dcb, &upfd);
        CHECK(fa > 0 && SetPixelFormat(dca, fa, &upfd));
        CHECK(fb > 0 && SetPixelFormat(dcb, fb, &upfd));
        /* SwapBuffers after SetPixelFormat before any wglMakeCurrent must succeed (Windows parity) */
        CHECK(SwapBuffers(dcb));
        HGLRC rca = wglCreateContext(dca), rcb = wglCreateContext(dcb);
        CHECK(rca && rcb);

        /* 1. Unbound SwapBuffers: draw -> wglMakeCurrent(NULL, NULL) -> SwapBuffers(dca) */
        CHECK(wglMakeCurrent(dca, rca));
        glViewport(0, 0, 128, 128);
        glClearColor(0.0f, 0.5f, 1.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(wglMakeCurrent(NULL, NULL) && wglGetCurrentContext() == NULL);
        for (int i = 0; i < 3; i++) {
            CHECK(SwapBuffers(dca));
            CHECK(wglGetCurrentContext() == NULL && wglGetCurrentDC() == NULL);
            pump();
        }

        /* 2. Cross-surface SwapBuffers: render B, make A current, SwapBuffers(dcb) -> A stays current! */
        CHECK(wglMakeCurrent(dcb, rcb));
        glViewport(0, 0, 128, 128);
        glClearColor(1.0f, 0.25f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(wglMakeCurrent(dca, rca));
        glClearColor(0.0f, 1.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        CHECK(SwapBuffers(dcb));
        CHECK(wglGetCurrentContext() == rca && wglGetCurrentDC() == dca);
        CHECK(pixel_is(16, 16, 0, 255, 0));   /* A's context & draw buffer stayed intact */
        CHECK(SwapBuffers(dca));

        /* 3. Review 359 M3: DestroyWindow(wa) leaves rca bound surfaceless on this thread; swapping wb
         * via egl_swap_surface must restore surfaceless rca in EGL (glGetString must stay non-NULL). */
        CHECK(DestroyWindow(wa));
        CHECK(wglGetCurrentContext() == rca);
        CHECK(SwapBuffers(dcb));
        CHECK(wglGetCurrentContext() == rca);
        CHECK(glGetString(GL_VENDOR) != NULL);

        CHECK(wglMakeCurrent(NULL, NULL));
        CHECK(wglDeleteContext(rcb));
        CHECK(wglDeleteContext(rca));
        ReleaseDC(wb, dcb);
        ReleaseDC(wa, dca);
        CHECK(DestroyWindow(wb));
    }

    /* ---- Review A-H1 + M4: concurrent SwapBuffers (interval 0 & 1) + DestroyWindow (CLOCK_MONOTONIC wait, no UAF) */
    for (int iter = 0; iter < 6; iter++) {
        HWND rw = CreateWindowExA(0, "TitaniaGL", "gl race", WS_POPUP | WS_VISIBLE, 0, 0, 128, 128, NULL, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(rw != NULL);
        pump();
        HDC rdc = GetDC(rw);
        PIXELFORMATDESCRIPTOR rpfd = { sizeof rpfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        int rfmt = ChoosePixelFormat(rdc, &rpfd);
        CHECK(rfmt > 0 && SetPixelFormat(rdc, rfmt, &rpfd));
        HGLRC rrc = wglCreateContext(rdc);
        CHECK(rrc != NULL);
        struct gl_race_ctx ctx = { rdc, rrc, iter & 1, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, gl_swap_race_thread, &ctx, 0, NULL);
        CHECK(th != NULL);
        for (int w_i = 0; w_i < 200 && !InterlockedCompareExchange(&ctx.ready, 0, 0); w_i++) Sleep(1);
        Sleep(4);
        CHECK(DestroyWindow(rw));
        InterlockedExchange(&ctx.stop, 1);
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        CHECK(wglDeleteContext(rrc));
        ReleaseDC(rw, rdc);
    }

    /* ---- BDO Run 8 P1 regression: WS_CHILD OpenGL windows get positioned subsurfaces (WS_BORDER
     * 1px inset, MoveWindow/resize, unbound SwapBuffers, multi-child without collision, hide/show
     * without 100 ms stall, SetParent reparenting, concurrent SwapBuffers + DestroyWindow(child)) */
    {
        HWND p1 = CreateWindowExA(0, "TitaniaGL", "gl child parent1", WS_POPUP | WS_VISIBLE, 0, 0, 240, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
        HWND p2 = CreateWindowExA(0, "TitaniaGL", "gl child parent2", WS_POPUP | WS_VISIBLE, 260, 0, 240, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(p1 && p2);
        HWND c1 = CreateWindowExA(0, "TitaniaGL", "", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | WS_CLIPCHILDREN | WS_BORDER,
                                  0, 0, 200, 160, p1, NULL, GetModuleHandleA(NULL), NULL);
        HWND c2 = CreateWindowExA(0, "TitaniaGL", "", WS_CHILD | WS_VISIBLE,
                                  160, 10, 60, 60, p1, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(c1 && c2);
        pump();
        /* Paint parent white (matching BDO CEFCLIENT) */
        HDC p1dc = GetDC(p1); RECT p1r = { 0, 0, 240, 200 };
        FillRect(p1dc, &p1r, (HBRUSH)GetStockObject(WHITE_BRUSH));
        ReleaseDC(p1, p1dc);

        /* Verify WS_BORDER 1px client inset -> 198x158 at offset (1,1) relative to parent */
        RECT cr1; GetClientRect(c1, &cr1);
        POINT org1 = { 0, 0 }; MapWindowPoints(c1, p1, &org1, 1);
        CHECK(cr1.right == 198 && cr1.bottom == 158 && org1.x == 1 && org1.y == 1);

        HDC dc1 = GetDC(c1), dc2 = GetDC(c2);
        PIXELFORMATDESCRIPTOR cpfd = { sizeof cpfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        int cf1 = ChoosePixelFormat(dc1, &cpfd), cf2 = ChoosePixelFormat(dc2, &cpfd);
        CHECK(cf1 > 0 && SetPixelFormat(dc1, cf1, &cpfd));
        CHECK(cf2 > 0 && SetPixelFormat(dc2, cf2, &cpfd));
        HGLRC rc1 = wglCreateContext(dc1), rc2 = wglCreateContext(dc2);
        CHECK(rc1 && rc2);

        /* Render solid blue on c1, solid red on c2: two sibling child GL windows do not collide */
        CHECK(wglMakeCurrent(dc1, rc1));
        glViewport(0, 0, 198, 158);
        glClearColor(0.0f, 0.5f, 1.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT);
        CHECK(pixel_is(0, 0, 0, 128, 255) && pixel_is(197, 157, 0, 128, 255));
        CHECK(SwapBuffers(dc1)); pump();

        /* Unbound SwapBuffers on child GL window (CEF3 ScopedGLContext pattern) */
        CHECK(wglMakeCurrent(NULL, NULL) && wglGetCurrentContext() == NULL);
        CHECK(SwapBuffers(dc1));
        CHECK(wglGetCurrentContext() == NULL);
        pump();

        /* Second sibling child GL window renders independently */
        CHECK(wglMakeCurrent(dc2, rc2));
        glViewport(0, 0, 60, 60);
        glClearColor(1.0f, 0.0f, 0.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT);
        CHECK(pixel_is(30, 30, 255, 0, 0));
        CHECK(SwapBuffers(dc2)); pump();

        /* Move & resize c1 -> client rect 118x88 at offset (21, 31) */
        CHECK(MoveWindow(c1, 20, 30, 120, 90, TRUE));
        pump();
        GetClientRect(c1, &cr1);
        org1.x = 0; org1.y = 0; MapWindowPoints(c1, p1, &org1, 1);
        CHECK(cr1.right == 118 && cr1.bottom == 88 && org1.x == 21 && org1.y == 31);
        CHECK(wglMakeCurrent(dc1, rc1));
        glViewport(0, 0, 118, 88);
        glClearColor(0.0f, 1.0f, 0.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT);
        CHECK(pixel_is(117, 87, 0, 255, 0));
        CHECK(SwapBuffers(dc1)); pump();

        /* Hiding child GL window: 15 swaps at interval 1 must NOT stall on compositor frame callbacks */
        CHECK(pSwapInterval(1));
        ShowWindow(c1, SW_HIDE); pump();
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < 15; i++) {
            glClearColor(0.0f, 1.0f, 0.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT);
            CHECK(SwapBuffers(dc1));
        }
        QueryPerformanceCounter(&t1);
        double ch_hidden_ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / f.QuadPart;
        printf("15 hidden child swaps at interval 1: %.1f ms\n", ch_hidden_ms);
        CHECK(ch_hidden_ms < 500.0);
        ShowWindow(c1, SW_SHOW); pump();
        CHECK(pSwapInterval(0));
        glClearColor(0.0f, 1.0f, 1.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT);
        CHECK(pixel_is(10, 10, 0, 255, 255));
        CHECK(SwapBuffers(dc1)); pump();

        /* Reparent c1 to p2: continues rendering cleanly */
        CHECK(SetParent(c1, p2) == p1);
        CHECK(MoveWindow(c1, 10, 15, 100, 80, TRUE));
        pump();
        glViewport(0, 0, 98, 78);
        glClearColor(1.0f, 1.0f, 0.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT);
        CHECK(pixel_is(97, 77, 255, 255, 0));
        CHECK(SwapBuffers(dc1)); pump();

        /* Review 370 M2: idle child GL window (no SwapBuffers, SWP_NOREDRAW) must sync immediately
         * on SetWindowPos, ShowWindow(SW_HIDE/SW_SHOW), and SetParent across toplevels. */
        CHECK(wglMakeCurrent(NULL, NULL));
        CHECK(SetWindowPos(c1, NULL, 30, 40, 100, 80, SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOREDRAW));
        pump();
        ShowWindow(c1, SW_HIDE);
        pump();
        ShowWindow(c1, SW_SHOW);
        pump();
        CHECK(SetParent(c1, p1) == p2);
        pump();
        CHECK(wglMakeCurrent(dc1, rc1));
        glClearColor(1.0f, 0.0f, 1.0f, 1.0f); glClear(GL_COLOR_BUFFER_BIT);
        CHECK(SwapBuffers(dc1)); pump();

        CHECK(wglMakeCurrent(NULL, NULL));
        CHECK(wglDeleteContext(rc2));
        CHECK(wglDeleteContext(rc1));
        ReleaseDC(c2, dc2);
        ReleaseDC(c1, dc1);
        CHECK(DestroyWindow(c2));
        CHECK(DestroyWindow(c1));
        CHECK(DestroyWindow(p2));
        CHECK(DestroyWindow(p1));
    }

    /* Concurrent SwapBuffers + DestroyWindow on a child GL window (interval 0 & 1, no UAF/protocol error) */
    for (int iter = 0; iter < 4; iter++) {
        HWND rp = CreateWindowExA(0, "TitaniaGL", "gl child race", WS_POPUP | WS_VISIBLE, 0, 0, 140, 140, NULL, NULL, GetModuleHandleA(NULL), NULL);
        HWND rcw = CreateWindowExA(0, "TitaniaGL", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 5, 5, 128, 128, rp, NULL, GetModuleHandleA(NULL), NULL);
        CHECK(rp && rcw);
        pump();
        HDC rdc = GetDC(rcw);
        PIXELFORMATDESCRIPTOR rpfd = { sizeof rpfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        int rfmt = ChoosePixelFormat(rdc, &rpfd);
        CHECK(rfmt > 0 && SetPixelFormat(rdc, rfmt, &rpfd));
        HGLRC rrc = wglCreateContext(rdc);
        CHECK(rrc != NULL);
        struct gl_race_ctx ctx = { rdc, rrc, iter & 1, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, gl_swap_race_thread, &ctx, 0, NULL);
        CHECK(th != NULL);
        for (int w_i = 0; w_i < 200 && !InterlockedCompareExchange(&ctx.ready, 0, 0); w_i++) Sleep(1);
        Sleep(4);
        CHECK(DestroyWindow(rcw));
        InterlockedExchange(&ctx.stop, 1);
        if (th) { WaitForSingleObject(th, 10000); CloseHandle(th); }
        CHECK(wglDeleteContext(rrc));
        ReleaseDC(rcw, rdc);
        CHECK(DestroyWindow(rp));
    }

    if (!fails) printf("OPENGL OK\n");
    return fails != 0;
}
