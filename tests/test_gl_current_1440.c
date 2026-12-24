/* wglMakeCurrent, wglCreateContext and other threads; with LD_PRELOAD=gl_watch.so, which counts and holds the driver's calls.
 *   test_gl_current_1440.exe single [wayland]   wglMakeCurrent of the only context, current already, reads no picture (bug: the whole
 *                                     one each time); a second thread's context still gets and leaves the right picture
 *   test_gl_current_1440.exe object [wayland]   wglMakeCurrent with a framebuffer object bound saves the window's back buffer
 *                                     (bug: the front buffer)
 *   test_gl_current_1440.exe create   while the driver creates a context, the other threads draw, delete and share
 *                                     (bug: they all waited for it)
 *   test_gl_current_1440.exe type     wglChoosePixelFormatARB: WGL_PIXEL_TYPE_ARB is matched exactly */
#include <windows.h>
#include <GL/gl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

enum { DESTROYED = 0x7E01, HOLD, STANDS, GO, READS, SWAPS, SHOWN_L, SHOWN_R };   /* gl_watch.c */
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
static HGLRC (WINAPI *create_attribs)(HDC, HGLRC, const int *);

/* ---- one context, and the threads that come with a second one */
#define RED 0xff0000u
#define BLUE 0x0000ffu
#define WHITE 0xffffffu
static BOOL wayland;
static void paint(unsigned c) { fill((c >> 16) / 255.0f, (c >> 8 & 255) / 255.0f, (c & 255) / 255.0f); }
static unsigned pixel(int x) { BYTE p[4] = { 1, 2, 3, 4 }; glReadPixels(x, 5, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, p); return p[0] << 16 | p[1] << 8 | p[2]; }
#define SEES(l, r, name) do { unsigned ll = pixel(5), rr = pixel(150); CHECK(ll == (l) && rr == (r), "%s: %06x %06x, not %06x %06x", name, ll, rr, (unsigned)(l), (unsigned)(r)); } while (0)
static void same(const char *name, HDC dc, HGLRC rc, int want)
{
    watch(READS);
    for (int i = 0; i < 20; i++) CHECK(wglMakeCurrent(dc, rc), "%s: %lu", name, GetLastError());
    int n = watch(READS);
    CHECK(n == want, "%s: 20 calls read %d pictures, not %d", name, n, want);
}
static struct { HDC dc; HGLRC rc; const int *attribs; int part; unsigned colour, left, right; BOOL swap, ok; HANDLE made, go; DWORD ms; } guest;
static volatile LONG guest_done;
static DWORD WINAPI guest_thread(void *arg)
{
    (void)arg;
    HGLRC rc = guest.rc ? guest.rc : guest.attribs ? create_attribs(guest.dc, NULL, guest.attribs) : wglCreateContext(guest.dc);
    if (guest.made) { SetEvent(guest.made); WaitForSingleObject(guest.go, 10000); }
    DWORD t = GetTickCount();
    guest.ok = rc && wglMakeCurrent(guest.dc, rc);
    guest.ms = GetTickCount() - t;
    GLuint tex = 0;
    glGenTextures(1, &tex); glBindTexture(GL_TEXTURE_2D, tex);
    glTexImage2D(GL_TEXTURE_2D, 0, GL_RGBA, 8, 8, 0, GL_RGBA, GL_UNSIGNED_BYTE, NULL);
    glDeleteTextures(1, &tex);
    guest.left = pixel(5); guest.right = pixel(150);
    glEnable(GL_SCISSOR_TEST); glScissor(0, 0, guest.part, 120);
    if (guest.part) paint(guest.colour);
    glDisable(GL_SCISSOR_TEST);
    if (guest.swap) SwapBuffers(guest.dc);
    glFlush(); glFinish();
    guest.ok = guest.ok && glGetError() == 0 && wglMakeCurrent(NULL, NULL) && (guest.rc || wglDeleteContext(rc));
    InterlockedExchange(&guest_done, 1);
    return 0;
}
static HANDLE guest_comes(HDC dc, HGLRC rc, int part, unsigned colour)
{
    guest.dc = dc; guest.rc = rc; guest.part = part; guest.colour = colour; guest.left = guest.right = 1; guest_done = 0;
    return CreateThread(NULL, 0, guest_thread, NULL, 0, NULL);
}
static void guest_went(HANDLE t, const char *name)
{
    CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0 && guest.ok && guest.ms < 500, "%s: %d, %lu ms", name, guest.ok, guest.ms);
    CloseHandle(t);
}
#define SAW(c, name) CHECK(guest.left == (c) && guest.right == (c), "%s: the second thread saw %06x %06x, not %06x", name, guest.left, guest.right, (unsigned)(c))
/* until the compositor shows what is swapped */
static void on_screen(HDC dc)
{
    MSG msg;
    watch(SWAPS);
    for (int i = 0, n = 0; i < 1000 && n < 3; i++) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        SwapBuffers(dc);
        n += watch(SWAPS);
        if (n < 3) Sleep(1); else return;
    }
    CHECK(0, "nothing is shown");
}
enum { THREAD_AFTER, THREAD_BEFORE, FIRST_AFTER };   /* who makes the second context, before or after the first one's last wglMakeCurrent */
enum { READ, AWAY, AGAIN, SHOW };                    /* what the first one does next */
static void visits(void)
{
    static const char *const makers[] = { "made by the second thread", "made by it before", "made by the first thread" };
    static const struct { const char *name; int part; unsigned colour, first; BOOL swap; } v[] = {
        { "loads", 0, 0, RED }, { "draws the left half", 80, WHITE, RED }, { "draws the left half black", 80, 0, RED },
        { "draws all black", 160, 0, RED }, { "swaps", 80, WHITE, RED, TRUE },
        { "loads, the picture is newer", 0, 0, BLUE }, { "draws the left half of a newer picture", 80, WHITE, BLUE } };
    HWND w;
    HDC dc = window(&w);
    guest.go = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE made = CreateEventW(NULL, FALSE, FALSE, NULL);
    for (int maker = THREAD_AFTER; maker <= FIRST_AFTER; maker++)
        for (unsigned i = 0; i < sizeof v / sizeof v[0]; i++)
            for (int next = READ; next <= SHOW; next++) {
                if (next == SHOW && !wayland) continue;   /* (nothing is shown) */
                if (v[i].first != RED && maker != THREAD_AFTER) continue;
                char name[160];
                snprintf(name, sizeof name, "%s, %s, then %s", v[i].name, makers[maker], next == READ ? "glReadPixels" : next == AWAY ? "wglMakeCurrent(NULL) and back" : next == AGAIN ? "wglMakeCurrent" : "SwapBuffers");
                HGLRC rc = wglCreateContext(dc), second = NULL;
                CHECK(rc && wglMakeCurrent(dc, rc), "%s: %lu", name, GetLastError());
                if (next == SHOW) on_screen(dc);
                HANDLE t = NULL;
                guest.swap = v[i].swap;
                if (maker == THREAD_BEFORE) { guest.made = made; t = guest_comes(dc, NULL, v[i].part, v[i].colour); WaitForSingleObject(made, 10000); }
                paint(RED);
                CHECK(wglMakeCurrent(dc, rc), "%s: %lu", name, GetLastError());
                if (maker == FIRST_AFTER) second = wglCreateContext(dc);
                if (v[i].first != RED) paint(v[i].first);
                if (maker == THREAD_BEFORE) SetEvent(guest.go); else t = guest_comes(dc, second, v[i].part, v[i].colour);
                guest_went(t, name);
                guest.made = NULL; guest.swap = FALSE;
                /* (nobody reads the first one's picture for a thread that comes with a context of its own meanwhile: black then) */
                if (maker != THREAD_AFTER) SAW(RED, name);
                else CHECK((guest.left == RED && guest.right == RED) || !((guest.left | guest.right) & 0xfcfcfc), "%s: the second thread saw %06x %06x", name, guest.left, guest.right);
                unsigned left = v[i].part ? v[i].colour : v[i].first, right = v[i].part == 160 ? v[i].colour : v[i].first;
                if (next == AWAY) CHECK(wglMakeCurrent(NULL, NULL) && wglMakeCurrent(dc, rc), "%s: %lu", name, GetLastError());
                if (next == READ || next == AWAY) SEES(left, right, name);
                else {   /* (whether these take in what was drawn there is another question; the rest is the first one's in any case) */
                    unsigned l, r;
                    if (next == AGAIN) { CHECK(wglMakeCurrent(dc, rc), "%s: %lu", name, GetLastError()); l = pixel(5); r = pixel(150); }
                    else { watch(SWAPS); CHECK(SwapBuffers(dc) && watch(SWAPS) == 1, "%s: not shown", name); l = watch(SHOWN_L); r = watch(SHOWN_R); }
                    CHECK((l == v[i].first || l == left) && (r == v[i].first || r == right), "%s: %06x %06x", name, l, r);
                }
                CHECK(glGetError() == 0 && wglMakeCurrent(NULL, NULL) && wglDeleteContext(rc) && (!second || wglDeleteContext(second)), "%s: %lu", name, GetLastError());
            }
    CloseHandle(made); CloseHandle(guest.go);
    DestroyWindow(w);
}
static void single(void)
{
    static const int core32[] = { 0x2091, 3, 0x2092, 2, 0x9126 /* PROFILE_MASK */, 1, 0 };
    HWND w, w2;
    HDC dc = window(&w), dc2 = window(&w2);
    HGLRC rc = wglCreateContext(dc), second = NULL;
    CHECK(rc && wglMakeCurrent(dc, rc), "%lu", GetLastError());
    create_attribs = (void *)wglGetProcAddress("wglCreateContextAttribsARB");
    CHECK(create_attribs != NULL, "no wglCreateContextAttribsARB");
    if (fails) return;
    paint(RED);
    same("one context", dc, rc, 0);
    SEES(RED, RED, "one context");
    CHECK(wglMakeCurrent(dc2, rc), "%lu", GetLastError());
    paint(BLUE);
    same("another window", dc2, rc, 0);
    CHECK(wglMakeCurrent(dc, rc), "%lu", GetLastError());
    SEES(RED, RED, "and back");

    /* whatever function makes it, whichever window it is for: from then on the picture is there for a second thread; deleted: as before */
    for (int i = 0; i < 4; i++) {
        char name[32];
        snprintf(name, sizeof name, "second context %d", i);
        paint(0x112200 + i);
        CHECK(wglMakeCurrent(dc, rc), "%s: %lu", name, GetLastError());
        second = i == 0 ? wglCreateContext(dc) : i == 1 ? wglCreateLayerContext(dc, 0) : i == 2 ? create_attribs(dc, NULL, NULL) : wglCreateContext(dc2);
        CHECK(second != NULL, "%s: %lu", name, GetLastError());
        guest_went(guest_comes(dc, second, 0, 0), name);
        SAW(0x112200u + i, name);
        SEES(0x112200u + i, 0x112200u + i, name);
        same(name, dc, rc, 20);
        CHECK(wglDeleteContext(second), "%s: %lu", name, GetLastError());
        same("it is deleted", dc, rc, 0);
        SEES(0x112200u + i, 0x112200u + i, name);
    }

    /* the first one is away when the second is made: that one has the window itself, or the first comes back before it */
    guest_went(guest_comes(dc, NULL, 160, WHITE), "all white");
    SEES(WHITE, WHITE, "all white");
    paint(RED);
    CHECK(wglMakeCurrent(dc, rc) && wglMakeCurrent(NULL, NULL), "%lu", GetLastError());
    second = wglCreateContext(dc);
    CHECK(second && wglMakeCurrent(dc, second), "%lu", GetLastError());
    SEES(RED, RED, "on the window itself");
    CHECK(wglMakeCurrent(NULL, NULL) && wglDeleteContext(second) && wglMakeCurrent(dc, rc), "%lu", GetLastError());
    paint(0x00ff00);
    CHECK(wglMakeCurrent(dc, rc) && wglMakeCurrent(NULL, NULL), "%lu", GetLastError());
    second = wglCreateContext(dc);
    CHECK(second && wglMakeCurrent(dc, rc), "%lu", GetLastError());
    guest_went(guest_comes(dc, second, 80, WHITE), "the first one was away");
    SAW(0x00ff00u, "the first one was away");
    SEES(WHITE, 0x00ff00u, "the first one was away");
    CHECK(wglDeleteContext(second), "%lu", GetLastError());

    /* the first one goes on with its frames: the second thread gets the picture */
    CHECK(wglMakeCurrent(dc2, rc), "%lu", GetLastError());
    paint(BLUE);
    CHECK(wglMakeCurrent(dc2, rc), "%lu", GetLastError());
    HANDLE t = guest_comes(dc2, NULL, 80, WHITE);
    while (!guest_done) { wglMakeCurrent(dc2, rc); Sleep(1); }
    guest_went(t, "frames go on");
    SAW(BLUE, "frames go on");

    /* another size, another window, the core profile */
    CHECK(wglMakeCurrent(dc, rc), "%lu", GetLastError());
    SetWindowPos(w, NULL, 0, 0, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE);
    if (wayland) { CHECK(wglMakeCurrent(dc, rc), "%lu", GetLastError()); on_screen(dc); }   /* (there the driver takes the size with the next frame) */
    CHECK(wglMakeCurrent(dc, rc), "%lu", GetLastError());
    paint(0xffff00);
    same("another size", dc, rc, 0);
    CHECK(pixel(299) == 0xffff00, "not the new size: %06x", pixel(299));
    second = wglCreateContext(dc);
    guest_went(guest_comes(dc, second, 80, WHITE), "another size");
    SAW(0xffff00u, "another size");
    SEES(WHITE, 0xffff00u, "another size");
    CHECK(pixel(299) == 0xffff00 && wglDeleteContext(second) && wglMakeCurrent(dc, rc), "%06x", pixel(299));
    DestroyWindow(w);
    dc = window(&w);
    CHECK(wglMakeCurrent(dc, rc), "%lu", GetLastError());
    paint(RED);
    same("a new window", dc, rc, 0);
    CHECK(wglMakeCurrent(NULL, NULL) && wglDeleteContext(rc), "%lu", GetLastError());
    rc = create_attribs(dc, NULL, core32);
    CHECK(rc && wglMakeCurrent(dc, rc), "%lu", GetLastError());
    paint(BLUE);
    same("core profile", dc, rc, 0);
    guest.attribs = core32;
    guest_went(guest_comes(dc, NULL, 80, 0), "core profile");
    guest.attribs = NULL;
    SEES(0u, BLUE, "core profile");
    CHECK(glGetError() == 0 && wglMakeCurrent(NULL, NULL) && wglDeleteContext(rc), "%lu", GetLastError());
    DestroyWindow(w); DestroyWindow(w2);
    visits();
}
static void object(void)
{
    HWND w;
    HDC dc = window(&w);
    HGLRC rc = wglCreateContext(dc), second = wglCreateContext(dc);
    CHECK(rc && second && wglMakeCurrent(dc, rc), "%lu", GetLastError());
    void (APIENTRY *gen)(GLsizei, GLuint *) = (void *)wglGetProcAddress("glGenFramebuffers"), (APIENTRY *bind)(GLenum, GLuint) = (void *)wglGetProcAddress("glBindFramebuffer");
    CHECK(gen && bind, "no framebuffer objects");
    if (fails) return;
    if (wayland) on_screen(dc);
    paint(BLUE);
    SwapBuffers(dc);
    paint(RED);
    GLuint fb = 0;
    GLint d = 0, r = 0, buffer = 0;
    glGetIntegerv(GL_READ_BUFFER, &buffer);
    gen(1, &fb); bind(0x8D40 /* GL_FRAMEBUFFER */, fb);
    CHECK(wglMakeCurrent(dc, rc), "%lu", GetLastError());
    glGetIntegerv(0x8CA6 /* GL_DRAW_FRAMEBUFFER_BINDING */, &d); glGetIntegerv(0x8CAA /* GL_READ_FRAMEBUFFER_BINDING */, &r);
    CHECK(d == (GLint)fb && r == (GLint)fb, "%d %d, not %u", d, r, fb);
    bind(0x8D40, 0);
    glGetIntegerv(GL_READ_BUFFER, &r);
    CHECK(r == buffer && glGetError() == 0, "%x, it was %x", r, buffer);
    guest_went(guest_comes(dc, second, 0, 0), "framebuffer object");
    SAW(RED, "framebuffer object");
    CHECK(wglMakeCurrent(NULL, NULL) && wglDeleteContext(second) && wglDeleteContext(rc), "%lu", GetLastError());
    DestroyWindow(w);
}

/* ---- a thread stands in eglCreateContext */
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
    wayland = argc > 2;
    if (!strcmp(m, "single")) single();
    else if (!strcmp(m, "object")) object();
    else if (!strcmp(m, "create")) create();
    else if (!strcmp(m, "type")) type();
    else return 2;
    if (!fails) printf("GL CURRENT %s OK\n", m);
    return fails != 0;
}
