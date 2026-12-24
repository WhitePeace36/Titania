/* wglCreateContext and other threads; with LD_PRELOAD=gl_watch.so, which counts and holds the driver's calls.
 *   test_gl_current_1440.exe create   while the driver creates a context, the other threads draw, delete and share
 *                                     (bug: they all waited for it)
 *   test_gl_current_1440.exe type     wglChoosePixelFormatARB: WGL_PIXEL_TYPE_ARB is matched exactly */
#include <windows.h>
#include <GL/gl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

enum { DESTROYED = 0x7E01, HOLD, STANDS, GO };   /* gl_watch.c */
static int watch(int name) { GLint v = -1; glGetIntegerv(name, &v); return v; }

static const PIXELFORMATDESCRIPTOR pfd = { sizeof pfd, 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32, .cDepthBits = 24, .cStencilBits = 8 };
static HDC window(HWND *w)
{
    *w = CreateWindowExW(0, L"glcur", L"glcur", WS_POPUP | WS_VISIBLE, 0, 0, 160, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HDC dc = GetDC(*w);
    CHECK(SetPixelFormat(dc, ChoosePixelFormat(dc, &pfd), &pfd), "%lu", GetLastError());
    return dc;
}
static void fill(float r, float g, float b) { glClearColor(r, g, b, 1); glClear(GL_COLOR_BUFFER_BIT); }

/* ---- a thread stands in eglCreateContext */
static HGLRC (WINAPI *create_attribs)(HDC, HGLRC, const int *);
static struct { HDC dc; HGLRC share, rc; BOOL lists; } job;
static DWORD WINAPI creator(void *arg)
{
    (void)arg;
    if (job.lists) return wglShareLists(job.share, job.rc) ? 0 : GetLastError();
    job.rc = create_attribs(job.dc, job.share, NULL);
    return job.rc ? 0 : GetLastError();
}
static HANDLE stand(HDC dc, HGLRC share, HGLRC lists)
{
    job.dc = dc; job.share = share; job.rc = lists; job.lists = lists != NULL;
    watch(HOLD);
    HANDLE t = CreateThread(NULL, 0, creator, NULL, 0, NULL);
    for (int i = 0; i < 5000 && !watch(STANDS); i++) Sleep(1);
    CHECK(watch(STANDS) == 1, "nobody creates a context");
    return t;
}
static DWORD go(HANDLE t)
{
    DWORD code = ~0u;
    CHECK(watch(STANDS) == 1, "the creation was over too early");
    watch(GO);
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(t, &code), "it does not end");
    CloseHandle(t);
    return code;
}
enum { DO_SWAP, DO_DELETE, DO_SHARE, DO_TAKE };
static struct { int what; HDC dc; HGLRC a, b; BOOL ok; } act;
static DWORD WINAPI actor(void *arg)
{
    (void)arg;
    switch (act.what) {
    case DO_SWAP: act.ok = wglMakeCurrent(act.dc, act.a); fill(0, 1, 0); act.ok = act.ok && SwapBuffers(act.dc) && SwapBuffers(act.dc) && wglMakeCurrent(NULL, NULL); break;
    case DO_DELETE: act.ok = wglDeleteContext(act.a); break;
    case DO_SHARE: act.ok = wglShareLists(act.a, act.b); break;
    case DO_TAKE: act.ok = wglMakeCurrent(act.dc, act.a) && wglMakeCurrent(NULL, NULL); break;
    }
    return 0;
}
/* in a thread of its own while the creation stands: it must come back before that goes on */
static void meanwhile(const char *name, int what, HDC dc, HGLRC a, HGLRC b)
{
    act.what = what; act.dc = dc; act.a = a; act.b = b; act.ok = FALSE;
    HANDLE t = CreateThread(NULL, 0, actor, NULL, 0, NULL);
    BOOL back = WaitForSingleObject(t, 5000) == WAIT_OBJECT_0;
    CHECK(back, "%s waits for another thread's wglCreateContext", name);
    if (!back) { watch(GO); WaitForSingleObject(t, 10000); }
    CHECK(act.ok, "%s failed", name);
    CloseHandle(t);
}
static BOOL has_texture(HDC dc, HGLRC rc, GLuint tex)
{
    BOOL yes = wglMakeCurrent(dc, rc) && glIsTexture(tex);
    return wglMakeCurrent(NULL, NULL) && yes;
}
static void create(void)
{
    HWND w, w2;
    HDC dc = window(&w), dc2 = window(&w2);
    HGLRC draw = wglCreateContext(dc), share = wglCreateContext(dc);
    CHECK(draw && share && wglMakeCurrent(dc, share), "%lu", GetLastError());
    create_attribs = (void *)wglGetProcAddress("wglCreateContextAttribsARB");
    CHECK(create_attribs != NULL, "no wglCreateContextAttribsARB");
    GLuint tex = 0;
    glGenTextures(1, &tex); glBindTexture(GL_TEXTURE_2D, tex); glFinish();
    CHECK(tex && wglMakeCurrent(NULL, NULL), "%u", tex);
    if (fails) return;

    /* the others draw; the context the new one shares with is deleted: that is over at once, the driver's context goes later */
    HANDLE t = stand(dc, share, NULL);
    meanwhile("SwapBuffers", DO_SWAP, dc2, draw, NULL);
    if (fails) { go(t); return; }
    watch(DESTROYED);
    meanwhile("wglDeleteContext", DO_DELETE, NULL, share, NULL);
    int early = watch(DESTROYED);
    CHECK(early == 0, "the driver's context went while another one was created from it");
    CHECK(!wglDeleteContext(share) && GetLastError() == ERROR_INVALID_HANDLE, "it is still there: %lu", GetLastError());
    DestroyWindow(w);   /* and the window the new one is for */
    DWORD err = go(t);
    CHECK(err == 0 && job.rc && has_texture(dc2, job.rc, tex), "the new context: %lu, or it does not share", err);
    CHECK(watch(DESTROYED) == 1, "the deleted context stays in the driver");
    share = job.rc;

    /* the one it shares with gets another driver context by wglShareLists: the new one stays with the old objects */
    HGLRC plain = wglCreateContext(dc2), from = wglCreateContext(dc2);
    t = stand(dc2, plain, NULL);
    watch(DESTROYED);
    meanwhile("wglShareLists", DO_SHARE, NULL, from, plain);
    CHECK(watch(DESTROYED) == 0, "the driver's context went while another one was created from it");
    err = go(t);
    CHECK(err == 0 && job.rc && wglDeleteContext(job.rc), "%lu", err);
    CHECK(watch(DESTROYED) == 2, "a context stays in the driver");
    CHECK(wglDeleteContext(plain) && wglDeleteContext(from), "%lu", GetLastError());

    /* wglShareLists itself creates one: the others draw, the first context may go */
    HGLRC second = create_attribs(dc2, share, NULL), lists = wglCreateContext(dc2);
    t = stand(NULL, second, lists);
    meanwhile("SwapBuffers", DO_SWAP, dc2, draw, NULL);
    meanwhile("wglDeleteContext", DO_DELETE, NULL, second, NULL);
    err = go(t);
    CHECK(err == 0 && has_texture(dc2, lists, tex), "wglShareLists: %lu, or it does not share", err);
    CHECK(wglDeleteContext(lists), "%lu", GetLastError());

    /* the second context is deleted or used meanwhile: as if that had come first */
    lists = wglCreateContext(dc2);
    t = stand(NULL, share, lists);
    meanwhile("wglDeleteContext", DO_DELETE, NULL, lists, NULL);
    err = go(t);
    CHECK(err == ERROR_INVALID_HANDLE, "wglShareLists with a deleted context: %lu", err);
    lists = wglCreateContext(dc2);
    t = stand(NULL, share, lists);
    meanwhile("wglMakeCurrent", DO_TAKE, dc2, lists, NULL);
    err = go(t);
    CHECK(err == 0 && has_texture(dc2, lists, tex), "wglShareLists with a context just used: %lu", err);
    watch(DESTROYED);
    CHECK(wglDeleteContext(lists) && wglDeleteContext(share) && wglDeleteContext(draw) && watch(DESTROYED) == 3, "%lu", GetLastError());
    DestroyWindow(w2);
}

static void type(void)
{
    HWND w;
    HDC dc = window(&w);
    HGLRC rc = wglCreateContext(dc);
    CHECK(rc && wglMakeCurrent(dc, rc), "%lu", GetLastError());
    BOOL (WINAPI *choose)(HDC, const int *, const FLOAT *, UINT, int *, UINT *) = (void *)wglGetProcAddress("wglChoosePixelFormatARB");
    CHECK(choose != NULL, "no wglChoosePixelFormatARB");
    if (fails) return;
    static const struct { int type; BOOL some; } t[] = { { 0x202B /* RGBA */, TRUE }, { 0x202C /* COLORINDEX */, FALSE }, { 0x21A0 /* RGBA_FLOAT */, FALSE } };
    for (unsigned i = 0; i < sizeof t / sizeof t[0]; i++) {
        int a[] = { 0x2001 /* DRAW_TO_WINDOW */, 1, 0x2010 /* SUPPORT_OPENGL */, 1, 0x2013 /* PIXEL_TYPE */, t[i].type, 0 }, f[4];
        UINT n = 99;
        BOOL ok = choose(dc, a, NULL, 4, f, &n);
        CHECK(ok && (n > 0) == t[i].some, "type %x: %d, %u formats", t[i].type, ok, n);
    }
    wglMakeCurrent(NULL, NULL); wglDeleteContext(rc); DestroyWindow(w);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    WNDCLASSW wc = { .style = CS_OWNDC, .lpfnWndProc = DefWindowProcW, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"glcur" };
    RegisterClassW(&wc);
    const char *m = argc > 1 ? argv[1] : "";
    if (!strcmp(m, "create")) create();
    else if (!strcmp(m, "type")) type();
    else return 2;
    if (!fails) printf("GL CURRENT %s OK\n", m);
    return fails != 0;
}
