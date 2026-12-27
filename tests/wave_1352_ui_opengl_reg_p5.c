/* Wave 1352: Hunter #2/#4 + Pass-5A/5B UI/Wayland/Focus/Visibility + OpenGL Regression & Sibling Closure */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); failures++; } \
} while (0)

#ifndef GL_DOUBLEBUFFER
#define GL_DOUBLEBUFFER 0x0C32
#endif
#ifndef GL_FRAMEBUFFER
#define GL_FRAMEBUFFER 0x8D40
#endif
#ifndef GL_READ_FRAMEBUFFER
#define GL_READ_FRAMEBUFFER 0x8CA8
#endif
#ifndef GL_DRAW_FRAMEBUFFER
#define GL_DRAW_FRAMEBUFFER 0x8CA9
#endif
#ifndef GL_READ_FRAMEBUFFER_BINDING
#define GL_READ_FRAMEBUFFER_BINDING 0x8CAA
#endif
#ifndef GL_DRAW_FRAMEBUFFER_BINDING
#define GL_DRAW_FRAMEBUFFER_BINDING 0x8CA6
#endif
#ifndef GL_PIXEL_PACK_BUFFER
#define GL_PIXEL_PACK_BUFFER 0x88EB
#endif
#ifndef GL_PIXEL_UNPACK_BUFFER
#define GL_PIXEL_UNPACK_BUFFER 0x88EC
#endif
#ifndef GL_PIXEL_PACK_BUFFER_BINDING
#define GL_PIXEL_PACK_BUFFER_BINDING 0x88ED
#endif
#ifndef GL_PIXEL_UNPACK_BUFFER_BINDING
#define GL_PIXEL_UNPACK_BUFFER_BINDING 0x88EF
#endif
#ifndef GL_CURRENT_PROGRAM
#define GL_CURRENT_PROGRAM 0x8B8D
#endif
#ifndef GL_VERTEX_SHADER
#define GL_VERTEX_SHADER 0x8B31
#endif
#ifndef GL_FRAGMENT_SHADER
#define GL_FRAGMENT_SHADER 0x8B30
#endif
#ifndef GL_STATIC_DRAW
#define GL_STATIC_DRAW 0x88E4
#endif
#ifndef GL_TEXTURE_2D
#define GL_TEXTURE_2D 0x0DE1
#endif
#ifndef WGL_CONTEXT_MAJOR_VERSION_ARB
#define WGL_CONTEXT_MAJOR_VERSION_ARB 0x2091
#define WGL_CONTEXT_MINOR_VERSION_ARB 0x2092
#define WGL_CONTEXT_FLAGS_ARB         0x2094
#define WGL_CONTEXT_PROFILE_MASK_ARB  0x9126
#define WGL_CONTEXT_CORE_PROFILE_BIT_ARB       0x0001
#define WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB 0x0002
#define WGL_CONTEXT_ES2_PROFILE_BIT_EXT        0x0004
#endif

#ifndef GL_MAX_DRAW_BUFFERS
#define GL_MAX_DRAW_BUFFERS 0x8824
#endif
typedef void (WINAPI *PFNGLDRAWBUFFERS)(GLsizei, const GLenum *);
typedef void (WINAPI *PFNGLGETFRAMEBUFFERPARAMETERIV)(GLenum, GLenum, GLint *);
typedef HGLRC (WINAPI *PFNWGLCREATECONTEXTATTRIBSARB)(HDC, HGLRC, const int *);
typedef void (WINAPI *PFNGLGENFRAMEBUFFERS)(GLsizei, GLuint *);
typedef void (WINAPI *PFNGLDELETEFRAMEBUFFERS)(GLsizei, const GLuint *);
typedef void (WINAPI *PFNGLBINDFRAMEBUFFER)(GLenum, GLuint);
typedef void (WINAPI *PFNGLGENBUFFERS)(GLsizei, GLuint *);
typedef void (WINAPI *PFNGLCREATEBUFFERS)(GLsizei, GLuint *);
typedef void (WINAPI *PFNGLDELETEBUFFERS)(GLsizei, const GLuint *);
typedef void (WINAPI *PFNGLBINDBUFFER)(GLenum, GLuint);
typedef void (WINAPI *PFNGLBUFFERDATA)(GLenum, ptrdiff_t, const void *, GLenum);
typedef void (WINAPI *PFNGLCREATETEXTURES)(GLenum, GLsizei, GLuint *);
typedef void (WINAPI *PFNGLCREATESAMPLERS)(GLsizei, GLuint *);
typedef void (WINAPI *PFNGLGENSAMPLERS)(GLsizei, GLuint *);
typedef void (WINAPI *PFNGLBINDSAMPLER)(GLuint, GLuint);
typedef void (WINAPI *PFNGLDELETESAMPLERS)(GLsizei, const GLuint *);
typedef GLuint (WINAPI *PFNGLCREATEPROGRAM)(void);
typedef void (WINAPI *PFNGLDELETEPROGRAM)(GLuint);
typedef GLuint (WINAPI *PFNGLCREATESHADER)(GLenum);
typedef void (WINAPI *PFNGLDELETESHADER)(GLuint);
typedef void (WINAPI *PFNGLSHADERSOURCE)(GLuint, GLsizei, const char *const *, const GLint *);
typedef void (WINAPI *PFNGLCOMPILESHADER)(GLuint);
typedef void (WINAPI *PFNGLATTACHSHADER)(GLuint, GLuint);
typedef void (WINAPI *PFNGLLINKPROGRAM)(GLuint);
typedef void (WINAPI *PFNGLUSEPROGRAM)(GLuint);
typedef GLuint (WINAPI *PFNGLCREATESHADERPROGRAMV)(GLenum, GLsizei, const char *const *);
typedef void (WINAPI *PFNGLWINDOWPOS2I)(GLint, GLint);
typedef BOOL (WINAPI *PFNWGLWINEDMABUFEXPORTSUPPORTEDWINE)(void);
typedef BOOL (WINAPI *PFNWGLWINEEXPORTDMABUFWINE)(unsigned, unsigned, void *, int *);

static HWND make_gl_win(const char *cls, BOOL dbl, HDC *out_dc, int *out_fmt)
{
    HWND w = CreateWindowExA(0, cls, "gl", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    if (!w) return NULL;
    HDC dc = GetDC(w);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof pfd);
    pfd.nSize = sizeof pfd;
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | (dbl ? PFD_DOUBLEBUFFER : 0);
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    pfd.cDepthBits = 24;
    int pf = ChoosePixelFormat(dc, &pfd);
    if (pf <= 0 || !SetPixelFormat(dc, pf, &pfd)) {
        ReleaseDC(w, dc);
        DestroyWindow(w);
        return NULL;
    }
    if (out_dc) *out_dc = dc;
    if (out_fmt) *out_fmt = pf;
    return w;
}

static void test_opengl_part_a(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "W1352GLClass";
    RegisterClassA(&wc);

    /* REG4-4: GL_DOUBLEBUFFER reports pixel format dbl across all glGet*v variants */
    HDC dc_sb = NULL, dc_db = NULL;
    HWND w_sb = make_gl_win("W1352GLClass", FALSE, &dc_sb, NULL);
    HWND w_db = make_gl_win("W1352GLClass", TRUE, &dc_db, NULL);
    CHECK(w_sb && w_db, "create GL windows failed");
    if (!w_sb || !w_db) return;

    HGLRC rc_sb = wglCreateContext(dc_sb);
    CHECK(rc_sb && wglMakeCurrent(dc_sb, rc_sb), "single-buffer ctx make current failed");
    {
        GLboolean b = 1; GLint iv = 1; GLfloat fv = 1.0f; GLdouble dv = 1.0;
        glGetBooleanv(GL_DOUBLEBUFFER, &b);
        glGetIntegerv(GL_DOUBLEBUFFER, &iv);
        glGetFloatv(GL_DOUBLEBUFFER, &fv);
        glGetDoublev(GL_DOUBLEBUFFER, &dv);
        CHECK(b == GL_FALSE && iv == 0 && fv == 0.0f && dv == 0.0,
              "REG4-4 single-buf GL_DOUBLEBUFFER mismatch: b=%d i=%d f=%g d=%g", b, iv, fv, dv);
        glClearColor(0.25f, 0.5f, 0.75f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        glFlush();
        glFinish();
        CHECK(glGetError() == GL_NO_ERROR, "REG4-4 single-buf flush error");
        /* Review #3: single-buffered front buffer preserved across glFlush/glFinish for glReadPixels */
        uint8_t px[4] = { 0, 0, 0, 0 };
        glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, px);
        CHECK(px[0] >= 60 && px[0] <= 68 && px[1] >= 124 && px[1] <= 132 && px[2] >= 188 && px[2] <= 196,
              "Review #3: single-buf glReadPixels after glFlush mismatch (%u,%u,%u)", px[0], px[1], px[2]);
        /* Review #5: glDrawBuffers(n > GL_MAX_DRAW_BUFFERS) & glGetFramebufferParameteriv invalid target */
        PFNGLDRAWBUFFERS pDrawBufs = (PFNGLDRAWBUFFERS)wglGetProcAddress("glDrawBuffers");
        PFNGLGETFRAMEBUFFERPARAMETERIV pGetFbParam = (PFNGLGETFRAMEBUFFERPARAMETERIV)wglGetProcAddress("glGetFramebufferParameteriv");
        if (pDrawBufs) {
            GLint max_db = 8, cur_db = 0;
            glGetIntegerv(GL_MAX_DRAW_BUFFERS, &max_db);
            glGetIntegerv(GL_DRAW_BUFFER, &cur_db);
            GLenum big_bufs[64];
            for (int k = 0; k < 64; k++) big_bufs[k] = GL_NONE;
            if (max_db > 0 && max_db < 64) {
                pDrawBufs(max_db + 1, big_bufs);
                CHECK(glGetError() == GL_INVALID_VALUE, "Review #5: glDrawBuffers(max+1) must set GL_INVALID_VALUE");
                GLint after_db = 0;
                glGetIntegerv(GL_DRAW_BUFFER, &after_db);
                CHECK(after_db == cur_db, "Review #5: glDrawBuffers(max+1) clobbered GL_DRAW_BUFFER");
            }
        }
        if (pGetFbParam) {
            GLint sentinel = 0x12345678;
            pGetFbParam(0xDEAD, GL_DOUBLEBUFFER, &sentinel);
            CHECK(glGetError() == GL_INVALID_ENUM && sentinel == 0x12345678,
                  "Review #5: glGetFramebufferParameteriv invalid target failed (v=%#x)", sentinel);
        }
    }
    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc_sb);

    HGLRC rc1 = wglCreateContext(dc_db);
    HGLRC rc2 = wglCreateContext(dc_db);
    CHECK(rc1 && rc2 && wglMakeCurrent(dc_db, rc1), "double-buffer ctx make current failed");
    {
        GLboolean b = 0; GLint iv = 0; GLfloat fv = 0.0f; GLdouble dv = 0.0;
        glGetBooleanv(GL_DOUBLEBUFFER, &b);
        glGetIntegerv(GL_DOUBLEBUFFER, &iv);
        glGetFloatv(GL_DOUBLEBUFFER, &fv);
        glGetDoublev(GL_DOUBLEBUFFER, &dv);
        CHECK(b == GL_TRUE && iv == 1 && fv == 1.0f && dv == 1.0,
              "REG4-4 double-buf GL_DOUBLEBUFFER mismatch: b=%d i=%d f=%g d=%g", b, iv, fv, dv);
    }

    PFNWGLCREATECONTEXTATTRIBSARB pCreateCtxAttribs = (PFNWGLCREATECONTEXTATTRIBSARB)wglGetProcAddress("wglCreateContextAttribsARB");
    PFNGLGENFRAMEBUFFERS pGenFB = (PFNGLGENFRAMEBUFFERS)wglGetProcAddress("glGenFramebuffers");
    PFNGLDELETEFRAMEBUFFERS pDelFB = (PFNGLDELETEFRAMEBUFFERS)wglGetProcAddress("glDeleteFramebuffers");
    PFNGLBINDFRAMEBUFFER pBindFB = (PFNGLBINDFRAMEBUFFER)wglGetProcAddress("glBindFramebuffer");
    PFNGLGENBUFFERS pGenBuf = (PFNGLGENBUFFERS)wglGetProcAddress("glGenBuffers");
    PFNGLDELETEBUFFERS pDelBuf = (PFNGLDELETEBUFFERS)wglGetProcAddress("glDeleteBuffers");
    PFNGLBINDBUFFER pBindBuf = (PFNGLBINDBUFFER)wglGetProcAddress("glBindBuffer");
    PFNGLBUFFERDATA pBufData = (PFNGLBUFFERDATA)wglGetProcAddress("glBufferData");
    PFNGLWINDOWPOS2I pWinPos2i = (PFNGLWINDOWPOS2I)wglGetProcAddress("glWindowPos2i");

    /* REG4-2 + Review #2 + SIB5B-10: FBOs are per-context in gen_fbos across ALL profiles,
     * and pending_gl_error is per-context + preserved across driver errors. */
    if (pGenFB && pBindFB && pDelFB) {
        CHECK(wglShareLists(rc1, rc2), "wglShareLists(rc1, rc2) failed (%lu)", GetLastError());
        /* Review #2: Compat shared contexts keep per-context gen_fbos (rc2 deleting rc1's FBO id does not erase rc1's entry) */
        GLuint cfbo = 0;
        pGenFB(1, &cfbo);
        CHECK(cfbo != 0, "compat glGenFramebuffers returned 0");
        pBindFB(GL_FRAMEBUFFER, cfbo);
        CHECK(glGetError() == GL_NO_ERROR, "compat bind own FBO failed");
        pBindFB(GL_FRAMEBUFFER, 0);
        CHECK(wglMakeCurrent(dc_db, rc2), "make rc2 current failed");
        pBindFB(GL_FRAMEBUFFER, cfbo);
        CHECK(glGetError() == GL_INVALID_OPERATION, "Review #2: compat FBO leaked into peer gen_fbos");
        pDelFB(1, &cfbo);
        while (glGetError() != GL_NO_ERROR) {}
        /* SIB5B-10: driver error + pending synthetic error both preserved per-context */
        glEnable(0xDEAD); /* driver GL_INVALID_ENUM */
        pBindFB(GL_FRAMEBUFFER, 999999u); /* synthetic GL_INVALID_OPERATION */
        /* Switch to rc1: rc1 must NOT see rc2's pending error, and its own cfbo entry must still exist */
        CHECK(wglMakeCurrent(dc_db, rc1), "switch back to rc1 failed");
        CHECK(glGetError() == GL_NO_ERROR, "SIB5B-10: pending_gl_error leaked to another context");
        pBindFB(GL_FRAMEBUFFER, cfbo);
        CHECK(glGetError() == GL_NO_ERROR, "Review #2: peer glDeleteFramebuffers erased rc1's gen_fbos entry");
        pBindFB(GL_FRAMEBUFFER, 0);
        pDelFB(1, &cfbo);
        /* Switch back to rc2: driver error first, then preserved synthetic error, then NO_ERROR */
        CHECK(wglMakeCurrent(dc_db, rc2), "switch back to rc2 failed");
        GLenum e1 = glGetError();
        GLenum e2 = glGetError();
        GLenum e3 = glGetError();
        CHECK(e1 == GL_INVALID_ENUM && e2 == GL_INVALID_OPERATION && e3 == GL_NO_ERROR,
              "SIB5B-10: expected INVALID_ENUM/INVALID_OPERATION/NO_ERROR, got %#x/%#x/%#x", e1, e2, e3);
        CHECK(wglMakeCurrent(dc_db, rc1), "return to rc1 failed");

        /* REG4-2: On Core Profile 3.2+, FBOs are strictly per-context (not shared, never block wglShareLists, cleared on recreate) */
        if (pCreateCtxAttribs) {
            const int c32[] = {
                WGL_CONTEXT_MAJOR_VERSION_ARB, 3,
                WGL_CONTEXT_MINOR_VERSION_ARB, 2,
                WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB,
                0
            };
            HGLRC c_a = pCreateCtxAttribs(dc_db, NULL, c32);
            HGLRC c_b = pCreateCtxAttribs(dc_db, NULL, c32);
            HGLRC c_c = pCreateCtxAttribs(dc_db, NULL, c32);
            if (c_a && c_b && c_c) {
                CHECK(wglShareLists(c_a, c_b), "REG4-2: core wglShareLists(c_a, c_b) failed");
                CHECK(wglMakeCurrent(dc_db, c_a), "make c_a current failed");
                GLuint fbo1 = 0;
                pGenFB(1, &fbo1);
                CHECK(fbo1 != 0, "core glGenFramebuffers returned 0");
                pBindFB(GL_FRAMEBUFFER, fbo1);
                CHECK(glGetError() == GL_NO_ERROR, "bind own core FBO failed");
                pBindFB(GL_FRAMEBUFFER, 0);

                /* Shared peer c_b MUST NOT accept c_a's FBO */
                CHECK(wglMakeCurrent(dc_db, c_b), "make c_b current failed");
                pBindFB(GL_FRAMEBUFFER, fbo1);
                CHECK(glGetError() == GL_INVALID_OPERATION, "REG4-2: core FBO leaked across share group");

                /* FBO created in c_c MUST NOT block wglShareLists(c_a, c_c), and old FBO is cleared on recreate */
                CHECK(wglMakeCurrent(dc_db, c_c), "make c_c current failed");
                GLuint fbo3 = 0;
                pGenFB(1, &fbo3);
                pBindFB(GL_FRAMEBUFFER, fbo3);
                pBindFB(GL_FRAMEBUFFER, 0);
                CHECK(glGetError() == GL_NO_ERROR, "c_c FBO setup error");
                CHECK(wglShareLists(c_a, c_c), "REG4-2: core FBO erroneously blocked wglShareLists (%lu)", GetLastError());
                pBindFB(GL_FRAMEBUFFER, fbo3);
                CHECK(glGetError() == GL_INVALID_OPERATION, "REG4-2: recreated core c_c kept stale gen_fbos entry");
                wglMakeCurrent(dc_db, c_a);
                pDelFB(1, &fbo1);
                wglMakeCurrent(dc_db, rc1);
            }
            if (c_c) wglDeleteContext(c_c);
            if (c_b) wglDeleteContext(c_b);
            if (c_a) wglDeleteContext(c_a);
        }
    }

    /* REG4-3 + SIB5B-6 (Compat): SwapBuffers (gl_exchange_front_back -> read_back + upload)
     * must preserve FBO, PBO, SWAP_BYTES, LSB_FIRST, READ/DRAW_BUFFER, CURRENT_PROGRAM, RASTER_POSITION. */
    if (pGenFB && pBindFB && pDelFB && pGenBuf && pBindBuf && pBufData && pDelBuf && pWinPos2i) {
        PFNGLCREATEPROGRAM pCreateProg = (PFNGLCREATEPROGRAM)wglGetProcAddress("glCreateProgram");
        PFNGLDELETEPROGRAM pDelProg = (PFNGLDELETEPROGRAM)wglGetProcAddress("glDeleteProgram");
        PFNGLCREATESHADER pCreateSh = (PFNGLCREATESHADER)wglGetProcAddress("glCreateShader");
        PFNGLDELETESHADER pDelSh = (PFNGLDELETESHADER)wglGetProcAddress("glDeleteShader");
        PFNGLSHADERSOURCE pShSrc = (PFNGLSHADERSOURCE)wglGetProcAddress("glShaderSource");
        PFNGLCOMPILESHADER pCompSh = (PFNGLCOMPILESHADER)wglGetProcAddress("glCompileShader");
        PFNGLATTACHSHADER pAttach = (PFNGLATTACHSHADER)wglGetProcAddress("glAttachShader");
        PFNGLLINKPROGRAM pLink = (PFNGLLINKPROGRAM)wglGetProcAddress("glLinkProgram");
        PFNGLUSEPROGRAM pUseProg = (PFNGLUSEPROGRAM)wglGetProcAddress("glUseProgram");

        GLuint fbo = 0, pbo_pack = 0, pbo_unpack = 0, prog = 0;
        pGenFB(1, &fbo);
        pGenBuf(1, &pbo_pack);
        pGenBuf(1, &pbo_unpack);
        pBindBuf(GL_PIXEL_PACK_BUFFER, pbo_pack);
        pBufData(GL_PIXEL_PACK_BUFFER, 64, NULL, GL_STATIC_DRAW);
        pBindBuf(GL_PIXEL_UNPACK_BUFFER, pbo_unpack);
        pBufData(GL_PIXEL_UNPACK_BUFFER, 64, NULL, GL_STATIC_DRAW);
        if (pCreateProg && pCreateSh && pShSrc && pCompSh && pAttach && pLink && pUseProg) {
            const char *vs = "#version 120\nvoid main(){gl_Position=vec4(0.0);}\n";
            const char *fs = "#version 120\nvoid main(){gl_FragColor=vec4(1.0);}\n";
            GLuint v = pCreateSh(GL_VERTEX_SHADER), f = pCreateSh(GL_FRAGMENT_SHADER);
            pShSrc(v, 1, &vs, NULL); pCompSh(v);
            pShSrc(f, 1, &fs, NULL); pCompSh(f);
            prog = pCreateProg();
            pAttach(prog, v); pAttach(prog, f); pLink(prog);
            pDelSh(v); pDelSh(f);
            pUseProg(prog);
        }
        pBindFB(GL_READ_FRAMEBUFFER, fbo);
        pBindFB(GL_DRAW_FRAMEBUFFER, fbo);
        glPixelStorei(GL_PACK_SWAP_BYTES, 1);
        glPixelStorei(GL_PACK_LSB_FIRST, 1);
        glPixelStorei(GL_UNPACK_SWAP_BYTES, 1);
        glPixelStorei(GL_UNPACK_LSB_FIRST, 1);
        pWinPos2i(37, 53);
        while (glGetError() != GL_NO_ERROR) {}

        SwapBuffers(dc_db);

        CHECK(glGetError() == GL_NO_ERROR, "REG4-3/SIB5B-6: SwapBuffers generated GL error");
        GLint rf = -1, df = -1, pp = -1, pu = -1, ps = -1, pl = -1, us = -1, ul = -1, cp = -1;
        GLfloat rpos[4] = { 0, 0, 0, 0 };
        glGetIntegerv(GL_READ_FRAMEBUFFER_BINDING, &rf);
        glGetIntegerv(GL_DRAW_FRAMEBUFFER_BINDING, &df);
        glGetIntegerv(GL_PIXEL_PACK_BUFFER_BINDING, &pp);
        glGetIntegerv(GL_PIXEL_UNPACK_BUFFER_BINDING, &pu);
        glGetIntegerv(GL_PACK_SWAP_BYTES, &ps);
        glGetIntegerv(GL_PACK_LSB_FIRST, &pl);
        glGetIntegerv(GL_UNPACK_SWAP_BYTES, &us);
        glGetIntegerv(GL_UNPACK_LSB_FIRST, &ul);
        glGetIntegerv(GL_CURRENT_PROGRAM, &cp);
        glGetFloatv(GL_CURRENT_RASTER_POSITION, rpos);
        CHECK(rf == (GLint)fbo && df == (GLint)fbo, "REG4-3: FBO binding clobbered (%d/%d vs %u)", rf, df, fbo);
        CHECK(pp == (GLint)pbo_pack && pu == (GLint)pbo_unpack, "REG4-3: PBO binding clobbered (%d/%d vs %u/%u)", pp, pu, pbo_pack, pbo_unpack);
        CHECK(ps == 1 && pl == 1 && us == 1 && ul == 1, "REG4-3: SWAP_BYTES/LSB_FIRST clobbered (%d/%d/%d/%d)", ps, pl, us, ul);
        if (prog) CHECK(cp == (GLint)prog, "REG4-3: CURRENT_PROGRAM clobbered (%d vs %u)", cp, prog);
        CHECK(rpos[0] == 37.0f && rpos[1] == 53.0f, "SIB5B-6: CURRENT_RASTER_POSITION clobbered (%g, %g)", rpos[0], rpos[1]);

        /* SIB5B-7 (Compat): wglUseFontBitmapsW preserves PBO + UNPACK_* state */
        glPixelStorei(GL_UNPACK_ROW_LENGTH, 17);
        glPixelStorei(GL_UNPACK_SKIP_PIXELS, 3);
        glPixelStorei(GL_UNPACK_SKIP_ROWS, 2);
        glPixelStorei(GL_UNPACK_ALIGNMENT, 1);
        GLuint list_base = glGenLists(2);
        BOOL fb_ok = wglUseFontBitmapsW(dc_db, 'A', 2, list_base);
        CHECK(fb_ok, "SIB5B-7: wglUseFontBitmapsW failed on compat ctx (%lu)", GetLastError());
        GLint rl = 0, sp = 0, sr = 0, al = 0, pu2 = 0, us2 = 0, ul2 = 0;
        glGetIntegerv(GL_UNPACK_ROW_LENGTH, &rl);
        glGetIntegerv(GL_UNPACK_SKIP_PIXELS, &sp);
        glGetIntegerv(GL_UNPACK_SKIP_ROWS, &sr);
        glGetIntegerv(GL_UNPACK_ALIGNMENT, &al);
        glGetIntegerv(GL_PIXEL_UNPACK_BUFFER_BINDING, &pu2);
        glGetIntegerv(GL_UNPACK_SWAP_BYTES, &us2);
        glGetIntegerv(GL_UNPACK_LSB_FIRST, &ul2);
        CHECK(rl == 17 && sp == 3 && sr == 2 && al == 1 && pu2 == (GLint)pbo_unpack && us2 == 1 && ul2 == 1,
              "SIB5B-7: unpack state clobbered (rl=%d sp=%d sr=%d al=%d pbo=%d sw=%d lsb=%d)", rl, sp, sr, al, pu2, us2, ul2);
        glDeleteLists(list_base, 2);

        pBindFB(GL_FRAMEBUFFER, 0);
        pBindBuf(GL_PIXEL_PACK_BUFFER, 0);
        pBindBuf(GL_PIXEL_UNPACK_BUFFER, 0);
        if (prog && pUseProg && pDelProg) { pUseProg(0); pDelProg(prog); }
        glPixelStorei(GL_PACK_SWAP_BYTES, 0); glPixelStorei(GL_PACK_LSB_FIRST, 0);
        glPixelStorei(GL_UNPACK_SWAP_BYTES, 0); glPixelStorei(GL_UNPACK_LSB_FIRST, 0);
        glPixelStorei(GL_UNPACK_ROW_LENGTH, 0); glPixelStorei(GL_UNPACK_SKIP_PIXELS, 0);
        glPixelStorei(GL_UNPACK_SKIP_ROWS, 0); glPixelStorei(GL_UNPACK_ALIGNMENT, 4);
        pDelFB(1, &fbo); pDelBuf(1, &pbo_pack); pDelBuf(1, &pbo_unpack);
    }

    /* SIB5B-9: DSA/sampler/shader-program/semaphore creators mark shared objects -> wglShareLists fails with ERROR_BUSY */
    {
        PFNGLCREATEBUFFERS pCreateBufs = (PFNGLCREATEBUFFERS)wglGetProcAddress("glCreateBuffers");
        PFNGLCREATETEXTURES pCreateTexs = (PFNGLCREATETEXTURES)wglGetProcAddress("glCreateTextures");
        PFNGLCREATESAMPLERS pCreateSamp = (PFNGLCREATESAMPLERS)wglGetProcAddress("glCreateSamplers");
        PFNGLGENSAMPLERS pGenSamp = (PFNGLGENSAMPLERS)wglGetProcAddress("glGenSamplers");
        PFNGLBINDSAMPLER pBindSamp = (PFNGLBINDSAMPLER)wglGetProcAddress("glBindSampler");
        PFNGLDELETESAMPLERS pDelSamp = (PFNGLDELETESAMPLERS)wglGetProcAddress("glDeleteSamplers");
        PFNGLCREATESHADERPROGRAMV pCreateSPV = (PFNGLCREATESHADERPROGRAMV)wglGetProcAddress("glCreateShaderProgramv");
        PFNGLDELETEPROGRAM pDelProg = (PFNGLDELETEPROGRAM)wglGetProcAddress("glDeleteProgram");

        if (pCreateBufs && pDelBuf) {
            HGLRC c = wglCreateContext(dc_db);
            wglMakeCurrent(dc_db, c);
            GLuint id = 0; pCreateBufs(1, &id);
            SetLastError(0);
            BOOL sh = wglShareLists(rc1, c);
            CHECK(!sh && GetLastError() == ERROR_BUSY, "SIB5B-9: glCreateBuffers did not block wglShareLists (sh=%d err=%lu)", sh, GetLastError());
            if (id) pDelBuf(1, &id);
            wglMakeCurrent(dc_db, rc1); wglDeleteContext(c);
        }
        if (pCreateTexs) {
            HGLRC c = wglCreateContext(dc_db);
            wglMakeCurrent(dc_db, c);
            GLuint id = 0; pCreateTexs(GL_TEXTURE_2D, 1, &id);
            SetLastError(0);
            BOOL sh = wglShareLists(rc1, c);
            CHECK(!sh && GetLastError() == ERROR_BUSY, "SIB5B-9: glCreateTextures did not block wglShareLists (sh=%d err=%lu)", sh, GetLastError());
            if (id) glDeleteTextures(1, &id);
            wglMakeCurrent(dc_db, rc1); wglDeleteContext(c);
        }
        if (pCreateSamp && pDelSamp) {
            HGLRC c = wglCreateContext(dc_db);
            wglMakeCurrent(dc_db, c);
            GLuint id = 0; pCreateSamp(1, &id);
            SetLastError(0);
            BOOL sh = wglShareLists(rc1, c);
            CHECK(!sh && GetLastError() == ERROR_BUSY, "SIB5B-9: glCreateSamplers did not block wglShareLists (sh=%d err=%lu)", sh, GetLastError());
            if (id) pDelSamp(1, &id);
            wglMakeCurrent(dc_db, rc1); wglDeleteContext(c);
        }
        if (pBindSamp && pGenSamp && pDelSamp) {
            HGLRC c = wglCreateContext(dc_db);
            wglMakeCurrent(dc_db, c);
            pBindSamp(0, 77u);
            SetLastError(0);
            BOOL sh = wglShareLists(rc1, c);
            CHECK(!sh && GetLastError() == ERROR_BUSY, "SIB5B-9: glBindSampler did not block wglShareLists (sh=%d err=%lu)", sh, GetLastError());
            pBindSamp(0, 0);
            wglMakeCurrent(dc_db, rc1); wglDeleteContext(c);
        }
        if (pCreateSPV && pDelProg) {
            HGLRC c = wglCreateContext(dc_db);
            wglMakeCurrent(dc_db, c);
            const char *src = "#version 120\nvoid main(){gl_Position=vec4(0.0);}\n";
            GLuint id = pCreateSPV(GL_VERTEX_SHADER, 1, &src);
            if (id) {
                SetLastError(0);
                BOOL sh = wglShareLists(rc1, c);
                CHECK(!sh && GetLastError() == ERROR_BUSY, "SIB5B-9: glCreateShaderProgramv did not block wglShareLists (sh=%d err=%lu)", sh, GetLastError());
                pDelProg(id);
            }
            wglMakeCurrent(dc_db, rc1); wglDeleteContext(c);
        }
    }

    /* REG4-3 + SIB5B-7 + SIB5B-8: Core 3.2, 3.0 forward-compat, and GLES contexts */
    if (pCreateCtxAttribs) {
        const int core_attrs[] = {
            WGL_CONTEXT_MAJOR_VERSION_ARB, 3,
            WGL_CONTEXT_MINOR_VERSION_ARB, 2,
            WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB,
            0
        };
        HGLRC core = pCreateCtxAttribs(dc_db, NULL, core_attrs);
        if (core) {
            CHECK(wglMakeCurrent(dc_db, core), "core ctx make current failed");
            while (glGetError() != GL_NO_ERROR) {}
            glClearColor(0.1f, 0.2f, 0.3f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            SwapBuffers(dc_db);
            CHECK(glGetError() == GL_NO_ERROR, "SIB5B-6: SwapBuffers on Core 3.2 poisoned glGetError()");

            SetLastError(0);
            BOOL fb_core = wglUseFontBitmapsW(dc_db, 'A', 2, 10);
            CHECK(!fb_core && GetLastError() == ERROR_INVALID_OPERATION,
                  "SIB5B-7: wglUseFontBitmapsW on Core 3.2 must fail with ERROR_INVALID_OPERATION (ok=%d err=%lu)", fb_core, GetLastError());
            CHECK(glGetError() == GL_NO_ERROR, "SIB5B-7: Core rejection poisoned glGetError()");
            wglMakeCurrent(NULL, NULL);
            wglDeleteContext(core);
        }

        /* SIB5B-8: GL 3.0 forward-compatible context snapshot/apply via wglCopyContext */
        const int fwd30_attrs[] = {
            WGL_CONTEXT_MAJOR_VERSION_ARB, 3,
            WGL_CONTEXT_MINOR_VERSION_ARB, 0,
            WGL_CONTEXT_FLAGS_ARB, WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB,
            0
        };
        HGLRC fwd_src = pCreateCtxAttribs(dc_db, NULL, fwd30_attrs);
        HGLRC fwd_dst = pCreateCtxAttribs(dc_db, NULL, fwd30_attrs);
        if (fwd_src && fwd_dst) {
            CHECK(wglMakeCurrent(dc_db, fwd_src), "fwd30 src make current failed");
            while (glGetError() != GL_NO_ERROR) {}
            glEnable(GL_DEPTH_TEST);
            glClearColor(0.25f, 0.5f, 0.75f, 1.0f);
            CHECK(wglCopyContext(fwd_src, fwd_dst, GL_ALL_ATTRIB_BITS), "SIB5B-8: wglCopyContext on 3.0 fwd failed");
            CHECK(glGetError() == GL_NO_ERROR, "SIB5B-8: snapshot on 3.0 fwd poisoned glGetError()");
            CHECK(wglMakeCurrent(dc_db, fwd_dst), "fwd30 dst make current failed");
            CHECK(glGetError() == GL_NO_ERROR, "SIB5B-8: apply on 3.0 fwd poisoned glGetError()");
            CHECK(glIsEnabled(GL_DEPTH_TEST), "SIB5B-8: DEPTH_TEST not copied on 3.0 fwd");
            wglMakeCurrent(NULL, NULL);
        }
        if (fwd_src) wglDeleteContext(fwd_src);
        if (fwd_dst) wglDeleteContext(fwd_dst);

        /* SIB5B-8: GLES 2.0/3.0 context snapshot/apply via wglCopyContext (skips glGetDoublev/glClearDepth/smooth hints) */
        const int es_attrs[] = {
            WGL_CONTEXT_MAJOR_VERSION_ARB, 2,
            WGL_CONTEXT_MINOR_VERSION_ARB, 0,
            WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_ES2_PROFILE_BIT_EXT,
            0
        };
        HGLRC es_src = pCreateCtxAttribs(dc_db, NULL, es_attrs);
        HGLRC es_dst = pCreateCtxAttribs(dc_db, NULL, es_attrs);
        if (es_src && es_dst) {
            CHECK(wglMakeCurrent(dc_db, es_src), "GLES src make current failed");
            while (glGetError() != GL_NO_ERROR) {}
            glEnable(GL_BLEND);
            CHECK(wglCopyContext(es_src, es_dst, GL_ENABLE_BIT | GL_DEPTH_BUFFER_BIT | GL_HINT_BIT), "SIB5B-8: wglCopyContext on GLES failed");
            CHECK(glGetError() == GL_NO_ERROR, "SIB5B-8: snapshot on GLES poisoned glGetError()");
            CHECK(wglMakeCurrent(dc_db, es_dst), "GLES dst make current failed");
            CHECK(glGetError() == GL_NO_ERROR, "SIB5B-8: apply on GLES poisoned glGetError()");
            CHECK(glIsEnabled(GL_BLEND), "SIB5B-8: BLEND not copied on GLES");
            wglMakeCurrent(NULL, NULL);
        }
        if (es_src) wglDeleteContext(es_src);
        if (es_dst) wglDeleteContext(es_dst);
    }

    /* SIB5B-16: wglWineExportDmaBufWINE smoke test on bitmap context (uses cur_ctx->edpy) */
    {
        HMODULE hgl = GetModuleHandleA("opengl32.dll");
        PFNWGLWINEDMABUFEXPORTSUPPORTEDWINE pSup = hgl ? (PFNWGLWINEDMABUFEXPORTSUPPORTEDWINE)GetProcAddress(hgl, "wglWineDmaBufExportSupportedWINE") : NULL;
        PFNWGLWINEEXPORTDMABUFWINE pExp = hgl ? (PFNWGLWINEEXPORTDMABUFWINE)GetProcAddress(hgl, "wglWineExportDmaBufWINE") : NULL;
        if (pSup && pExp) {
            BITMAPINFO bi;
            memset(&bi, 0, sizeof bi);
            bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bi.bmiHeader.biWidth = 16;
            bi.bmiHeader.biHeight = -16;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            void *bits = NULL;
            HDC mdc = CreateCompatibleDC(NULL);
            HBITMAP bmp = CreateDIBSection(mdc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
            HGDIOBJ oldb = SelectObject(mdc, bmp);
            PIXELFORMATDESCRIPTOR pfd;
            memset(&pfd, 0, sizeof pfd);
            pfd.nSize = sizeof pfd; pfd.nVersion = 1;
            pfd.dwFlags = PFD_DRAW_TO_BITMAP | PFD_SUPPORT_OPENGL | PFD_SUPPORT_GDI;
            pfd.iPixelType = PFD_TYPE_RGBA; pfd.cColorBits = 32;
            int pf = ChoosePixelFormat(mdc, &pfd);
            if (pf > 0 && SetPixelFormat(mdc, pf, &pfd)) {
                HGLRC brc = wglCreateContext(mdc);
                if (brc && wglMakeCurrent(mdc, brc)) {
                    (void)pSup();
                    struct { UINT a, b, c; UINT64 d; } desc;
                    int fd = -2;
                    SetLastError(0);
                    BOOL ok = pExp(0, GL_TEXTURE_2D, &desc, &fd);
                    CHECK(!ok && fd == -1 && GetLastError() == ERROR_INVALID_PARAMETER, "SIB5B-16 invalid param check");
                    wglMakeCurrent(NULL, NULL);
                    wglDeleteContext(brc);
                }
            }
            SelectObject(mdc, oldb);
            DeleteObject(bmp);
            DeleteDC(mdc);
        }
    }

    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc2);
    wglDeleteContext(rc1);
    ReleaseDC(w_sb, dc_sb);
    ReleaseDC(w_db, dc_db);
    DestroyWindow(w_sb);
    DestroyWindow(w_db);
}

/* ---- Part B: UI / Wayland / Focus / Visibility / Thread-Affinity ---- */

static volatile LONG g_dwp_wins = 0;
static HANDLE g_dwp_go = NULL;
static volatile HDWP g_dwp_shared = NULL;
static HWND g_dwp_win = NULL;

static DWORD WINAPI dwp_racer(LPVOID arg)
{
    int role = (int)(intptr_t)arg;
    WaitForSingleObject(g_dwp_go, 5000);
    HDWP d = g_dwp_shared;
    if (role == 0) {
        DeferWindowPos(d, g_dwp_win, NULL, 10, 10, 50, 50, SWP_NOZORDER | SWP_NOACTIVATE);
    }
    if (EndDeferWindowPos(d)) InterlockedIncrement(&g_dwp_wins);
    return 0;
}

static void wait_threads_pumping(HANDLE *hs, DWORD n)
{
    DWORD done_mask = 0;
    while (done_mask != ((1u << n) - 1u)) {
        HANDLE pending[4];
        DWORD idx[4], np = 0;
        for (DWORD i = 0; i < n; i++) {
            if (!(done_mask & (1u << i))) { pending[np] = hs[i]; idx[np] = i; np++; }
        }
        DWORD r = MsgWaitForMultipleObjects(np, pending, FALSE, 5000, QS_ALLINPUT);
        if (r >= WAIT_OBJECT_0 && r < WAIT_OBJECT_0 + np) {
            done_mask |= (1u << idx[r - WAIT_OBJECT_0]);
        } else if (r == WAIT_OBJECT_0 + np) {
            MSG msg;
            while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageA(&msg);
            }
        } else {
            break;
        }
    }
}

static void test_sib5a_1_dwp_race(void)
{
    g_dwp_win = CreateWindowExA(0, "STATIC", "dwp", WS_POPUP, 0, 0, 40, 40, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(g_dwp_win != NULL, "SIB5A-1 window create failed");
    g_dwp_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 60; i++) {
        g_dwp_wins = 0;
        ResetEvent(g_dwp_go);
        g_dwp_shared = BeginDeferWindowPos(2);
        CHECK(g_dwp_shared != NULL, "BeginDeferWindowPos failed");
        HANDLE ths[2];
        ths[0] = CreateThread(NULL, 0, dwp_racer, (LPVOID)0, 0, NULL);
        ths[1] = CreateThread(NULL, 0, dwp_racer, (LPVOID)1, 0, NULL);
        SetEvent(g_dwp_go);
        wait_threads_pumping(ths, 2);
        CloseHandle(ths[0]);
        CloseHandle(ths[1]);
        CHECK(g_dwp_wins == 1, "SIB5A-1 iter %d: expected exactly 1 EndDeferWindowPos winner, got %ld", i, g_dwp_wins);
    }
    CloseHandle(g_dwp_go);
    DestroyWindow(g_dwp_win);
}

typedef struct {
    HWND hwnd;
    DWORD tid;
    volatile DWORD wpc_tid;
    volatile LONG killfocus_seen;
    volatile BOOL killfocus_enabled;
    HANDLE ready;
    HANDLE done;
} worker_ui_t;

static LRESULT CALLBACK worker_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    worker_ui_t *st = (worker_ui_t *)GetWindowLongPtrA(h, GWLP_USERDATA);
    if (st) {
        if (m == WM_WINDOWPOSCHANGING) st->wpc_tid = GetCurrentThreadId();
        if (m == WM_KILLFOCUS) {
            st->killfocus_enabled = IsWindowEnabled(h);
            InterlockedIncrement(&st->killfocus_seen);
        }
    }
    return DefWindowProcA(h, m, wp, lp);
}

static DWORD WINAPI ui_worker_thread(LPVOID arg)
{
    worker_ui_t *st = (worker_ui_t *)arg;
    st->tid = GetCurrentThreadId();
    st->hwnd = CreateWindowExA(0, "W1352WorkerClass", "wrk", WS_POPUP | WS_VISIBLE, 10, 10, 80, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetWindowLongPtrA(st->hwnd, GWLP_USERDATA, (LONG_PTR)st);
    /* REG2-3: Set custom cursor on this thread while inactive (or active) */
    SetCursor(LoadCursorA(NULL, IDC_CROSS));
    SetEvent(st->ready);
    while (WaitForSingleObject(st->done, 0) != WAIT_OBJECT_0) {
        MSG msg;
        if (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageA(&msg);
        } else {
            MsgWaitForMultipleObjects(1, &st->done, FALSE, 50, QS_ALLINPUT);
        }
    }
    DestroyWindow(st->hwnd);
    return 0;
}

static volatile LONG g_actapp_true_count = 0;
static volatile BOOL g_killfocus_was_enabled = TRUE;

static LRESULT CALLBACK main_ui_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ACTIVATEAPP && wp) InterlockedIncrement(&g_actapp_true_count);
    if (m == WM_KILLFOCUS) g_killfocus_was_enabled = IsWindowEnabled(h);
    return DefWindowProcA(h, m, wp, lp);
}

static DWORD WINAPI ui_ext_exit_thread(LPVOID arg)
{
    (void)arg;
    typedef BOOL (WINAPI *pfn_t)(BOOL);
    HMODULE u = GetModuleHandleA("user32.dll");
    pfn_t pReg = u ? (pfn_t)GetProcAddress(u, "RegisterTouchPadCapable") : NULL;
    if (pReg) pReg(TRUE);
    return 0;
}

static void test_ui_part_b(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = main_ui_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "W1352MainClass";
    RegisterClassA(&wc);
    wc.lpfnWndProc = worker_wndproc;
    wc.lpszClassName = "W1352WorkerClass";
    RegisterClassA(&wc);

    HWND w1 = CreateWindowExA(0, "W1352MainClass", "w1", WS_OVERLAPPEDWINDOW, 20, 20, 200, 150, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND w2 = CreateWindowExA(0, "W1352MainClass", "w2", WS_OVERLAPPEDWINDOW, 40, 40, 200, 150, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND w_noact = CreateWindowExA(WS_EX_NOACTIVATE, "W1352MainClass", "noact", WS_POPUP, 60, 60, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND w_dis = CreateWindowExA(0, "W1352MainClass", "dis", WS_POPUP | WS_DISABLED, 80, 80, 100, 100, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND w_msg = CreateWindowExA(0, "W1352MainClass", "msg", WS_OVERLAPPED, 0, 0, 10, 10, HWND_MESSAGE, NULL, GetModuleHandleA(NULL), NULL);
    HWND w_child = CreateWindowExA(0, "W1352MainClass", "ch", WS_CHILD | WS_VISIBLE, 5, 5, 40, 40, w1, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(w1 && w2 && w_noact && w_dis && w_msg && w_child, "UI windows creation failed");

    ShowWindow(w1, SW_SHOW);
    CHECK(GetActiveWindow() == w1 && GetForegroundWindow() == w1, "w1 should be active after SW_SHOW");

    /* REG2-1 + SIB5A-3: WS_EX_NOACTIVATE and WS_DISABLED must not steal activation on ShowWindow */
    ShowWindow(w_noact, SW_SHOW);
    CHECK(GetActiveWindow() == w1 && GetForegroundWindow() == w1, "REG2-1: WS_EX_NOACTIVATE stole active on ShowWindow");
    ShowWindow(w_dis, SW_SHOW);
    CHECK(GetActiveWindow() == w1 && GetForegroundWindow() == w1, "REG2-1: WS_DISABLED stole active on ShowWindow");

    /* SIB5A-3: ShowWindow switching active within same app must NOT send spurious WM_ACTIVATEAPP(TRUE) */
    g_actapp_true_count = 0;
    ShowWindow(w2, SW_SHOW);
    CHECK(GetActiveWindow() == w2, "w2 should become active on SW_SHOW");
    CHECK(g_actapp_true_count == 0, "SIB5A-3: spurious WM_ACTIVATEAPP(TRUE) on intra-app ShowWindow (%ld)", g_actapp_true_count);

    /* SIB5A-6: BringWindowToTop / SwitchToThisWindow / SetWindowPos / DefWindowProc(WM_MOUSEACTIVATE) guards */
    BringWindowToTop(w_noact);
    CHECK(GetActiveWindow() == w2, "SIB5A-6: BringWindowToTop(WS_EX_NOACTIVATE) stole active");
    BringWindowToTop(w_dis);
    CHECK(GetActiveWindow() == w2, "SIB5A-6: BringWindowToTop(WS_DISABLED) stole active");
    SwitchToThisWindow(w_noact, TRUE);
    CHECK(GetActiveWindow() == w2, "SIB5A-6: SwitchToThisWindow(WS_EX_NOACTIVATE) stole active");
    SwitchToThisWindow(w_dis, TRUE);
    CHECK(GetActiveWindow() == w2, "SIB5A-6: SwitchToThisWindow(WS_DISABLED) stole active");
    SetWindowPos(w_noact, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    CHECK(GetActiveWindow() == w2, "SIB5A-6: SetWindowPos(WS_EX_NOACTIVATE) stole active");
    LRESULT ma = DefWindowProcA(w_noact, WM_MOUSEACTIVATE, (WPARAM)w_noact, MAKELONG(HTCLIENT, WM_LBUTTONDOWN));
    CHECK(ma == MA_NOACTIVATE, "SIB5A-6: DefWindowProc(WM_MOUSEACTIVATE) on WS_EX_NOACTIVATE returned %ld, expected MA_NOACTIVATE", (long)ma);

    /* SIB5A-7/8: SetForegroundWindow / SetActiveWindow / SetFocus Win11 rejections */
    CHECK(!SetForegroundWindow(w_child), "SIB5A-8: SetForegroundWindow(WS_CHILD) must fail");
    CHECK(!SetForegroundWindow(w_dis), "SIB5A-8: SetForegroundWindow(WS_DISABLED) must fail");
    CHECK(!SetForegroundWindow(w_msg), "SIB5A-8: SetForegroundWindow(message_only) must fail");
    CHECK(SetActiveWindow(w_dis) == NULL, "SIB5A-8: SetActiveWindow(WS_DISABLED) must return NULL");
    CHECK(SetActiveWindow(w_msg) == NULL, "SIB5A-8: SetActiveWindow(message_only) must return NULL");
    /* Win11 26100 (sweep120_win26100_{x64,x86}.tsv S120-GSA-09): SetActiveWindow(child) returns NULL without activating parent */
    HWND prev_a = SetActiveWindow(w_child);
    CHECK(prev_a == NULL && GetActiveWindow() == w2, "SIB5A-8: SetActiveWindow(child) must return NULL and keep w2 (prev=%p act=%p)", prev_a, GetActiveWindow());
    CHECK(SetFocus(w_dis) == NULL, "SIB5A-8: SetFocus(WS_DISABLED) must fail");
    CHECK(SetFocus(w_msg) == NULL, "SIB5A-8: SetFocus(message_only) must fail");

    /* SIB5A-10: SetWindowPos(SWP_NOACTIVATE | SWP_HIDEWINDOW) must NOT deactivate active window */
    SetActiveWindow(w1);
    SetFocus(w1);
    SetWindowPos(w1, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_HIDEWINDOW);
    CHECK(GetActiveWindow() == w1 && GetForegroundWindow() == w1 && GetFocus() == w1,
          "SIB5A-10: SWP_NOACTIVATE|SWP_HIDEWINDOW deactivated active window (act=%p fg=%p foc=%p)",
          GetActiveWindow(), GetForegroundWindow(), GetFocus());
    SetWindowPos(w1, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_SHOWWINDOW);

    /* REG2-2 + SIB5A-5: WM_SETREDRAW + SetWindowLong(GWL_STYLE) + ShowWindow */
    SendMessageA(w1, WM_SETREDRAW, FALSE, 0);
    CHECK(!IsWindowVisible(w1) && !(GetWindowLongA(w1, GWL_STYLE) & WS_VISIBLE), "REG2-2: WM_SETREDRAW(FALSE) must clear WS_VISIBLE");
    /* Tweaking unrelated style bits while no_redraw is set must not lose w->visible */
    LONG st1 = GetWindowLongA(w1, GWL_STYLE);
    SetWindowLongA(w1, GWL_STYLE, st1 | WS_BORDER);
    SendMessageA(w1, WM_SETREDRAW, TRUE, 0);
    CHECK(IsWindowVisible(w1) && (GetWindowLongA(w1, GWL_STYLE) & WS_VISIBLE), "REG2-2: WM_SETREDRAW(TRUE) after GWL_STYLE tweak lost visibility");

    /* Explicitly setting WS_VISIBLE via GWL_STYLE clears no_redraw */
    SendMessageA(w1, WM_SETREDRAW, FALSE, 0);
    SetWindowLongA(w1, GWL_STYLE, GetWindowLongA(w1, GWL_STYLE) | WS_VISIBLE);
    CHECK(IsWindowVisible(w1), "REG2-2: explicit GWL_STYLE |= WS_VISIBLE must clear no_redraw");

    /* ShowWindow clears no_redraw and sees was == FALSE */
    SendMessageA(w1, WM_SETREDRAW, FALSE, 0);
    BOOL was_vis = ShowWindow(w1, SW_SHOW);
    CHECK(!was_vis && IsWindowVisible(w1), "SIB5A-5: ShowWindow after WM_SETREDRAW(FALSE) was=%d vis=%d", was_vis, IsWindowVisible(w1));

    /* WM_SETREDRAW(TRUE) on a hidden window sets WS_VISIBLE (Win11) */
    HWND w_hid = CreateWindowExA(0, "W1352MainClass", "hid", WS_POPUP, 0, 0, 50, 50, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(!IsWindowVisible(w_hid), "w_hid starts hidden");
    SendMessageA(w_hid, WM_SETREDRAW, TRUE, 0);
    CHECK(IsWindowVisible(w_hid) && (GetWindowLongA(w_hid, GWL_STYLE) & WS_VISIBLE), "SIB5A-5: WM_SETREDRAW(TRUE) on hidden window must set WS_VISIBLE");
    DestroyWindow(w_hid);

    /* SIB5A-9: EnableWindow(h, FALSE) sets WS_DISABLED BEFORE WM_KILLFOCUS */
    SetActiveWindow(w1);
    SetFocus(w1);
    g_killfocus_was_enabled = TRUE;
    EnableWindow(w1, FALSE);
    CHECK(!g_killfocus_was_enabled, "SIB5A-9: IsWindowEnabled was still TRUE during WM_KILLFOCUS");
    CHECK(GetFocus() == NULL, "SIB5A-9: focus not cleared on EnableWindow(FALSE)");
    EnableWindow(w1, TRUE);

    /* REG2-5: DestroyWindow hands off activation to eligible owner without spurious WM_ACTIVATEAPP(TRUE),
     * and skips minimized/WS_EX_NOACTIVATE owners */
    HWND owned = CreateWindowExA(0, "W1352MainClass", "owned", WS_POPUP | WS_VISIBLE, 10, 10, 50, 50, w1, NULL, GetModuleHandleA(NULL), NULL);
    SetActiveWindow(owned);
    CHECK(GetActiveWindow() == owned, "owned should be active");
    g_actapp_true_count = 0;
    DestroyWindow(owned);
    CHECK(GetActiveWindow() == w1, "REG2-5: owner w1 should become active after destroying owned");
    CHECK(g_actapp_true_count == 0, "REG2-5: DestroyWindow fired spurious WM_ACTIVATEAPP(TRUE) (%ld)", g_actapp_true_count);

    /* DestroyWindow skips minimized owner */
    ShowWindow(w1, SW_SHOWMINIMIZED);
    HWND owned2 = CreateWindowExA(0, "W1352MainClass", "owned2", WS_POPUP | WS_VISIBLE, 10, 10, 50, 50, w1, NULL, GetModuleHandleA(NULL), NULL);
    SetActiveWindow(owned2);
    DestroyWindow(owned2);
    CHECK(GetActiveWindow() == w2, "REG2-5: DestroyWindow activated minimized owner instead of eligible sibling w2 (got %p)", GetActiveWindow());
    ShowWindow(w1, SW_RESTORE);

    /* SIB5A-4: SetParent to HWND_MESSAGE / local parent and back to desktop */
    HWND w_rep = CreateWindowExA(0, "W1352MainClass", "rep", WS_POPUP | WS_VISIBLE, 10, 10, 50, 50, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetParent(w_rep, HWND_MESSAGE);
    CHECK(!IsWindowVisible(w_rep), "SIB5A-4: reparented to HWND_MESSAGE must not be visible");
    SetParent(w_rep, NULL);
    CHECK(IsWindowVisible(w_rep), "SIB5A-4: reparented back to desktop must be visible");
    SetParent(w_rep, w1);
    CHECK(GetAncestor(w_rep, GA_PARENT) == w1, "SIB5A-4: reparented to local parent w1");
    SetParent(w_rep, NULL);
    CHECK(GetAncestor(w_rep, GA_PARENT) == GetDesktopWindow(), "SIB5A-4: reparented from local parent back to desktop");
    DestroyWindow(w_rep);

    /* SIB5A-2 + REG2-3 + SIB5A-9 (cross-thread): worker thread window */
    SetCursor(LoadCursorA(NULL, IDC_ARROW));
    worker_ui_t wt;
    memset(&wt, 0, sizeof wt);
    wt.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    wt.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hth = CreateThread(NULL, 0, ui_worker_thread, &wt, 0, NULL);
    WaitForSingleObject(wt.ready, 5000);
    CHECK(wt.hwnd != NULL, "worker hwnd created");

    /* SIB5A-2: Cross-thread SetWindowPos dispatches WM_WINDOWPOSCHANGING on owner thread */
    wt.wpc_tid = 0;
    SetWindowPos(wt.hwnd, NULL, 15, 15, 90, 90, SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(wt.wpc_tid == wt.tid, "SIB5A-2: WM_WINDOWPOSCHANGING ran on tid %lu instead of owner tid %lu", wt.wpc_tid, wt.tid);

    /* REG2-3: Activating worker thread's window applies its SetCursor(IDC_CROSS) */
    SetForegroundWindow(wt.hwnd);
    {
        CURSORINFO ci;
        ci.cbSize = sizeof ci;
        CHECK(GetCursorInfo(&ci) && ci.hCursor == LoadCursorA(NULL, IDC_CROSS),
              "REG2-3: sync_queue_cursor_state did not apply worker thread cursor (got %p)", ci.hCursor);
    }

    /* SIB5A-9: Win11 (user32:win:8477): cross-thread unattached EnableWindow(FALSE) disables wt.hwnd
     * without clearing its thread's focus or sending WM_KILLFOCUS; same-thread EnableWindow(FALSE) clears focus. */
    wt.killfocus_seen = 0;
    wt.killfocus_enabled = TRUE;
    EnableWindow(wt.hwnd, FALSE);
    Sleep(30);
    CHECK(!IsWindowEnabled(wt.hwnd) && wt.killfocus_seen == 0,
          "SIB5A-9: cross-thread unattached EnableWindow(FALSE) enabled=%d killfocus_seen=%ld",
          IsWindowEnabled(wt.hwnd), wt.killfocus_seen);
    EnableWindow(wt.hwnd, TRUE);
    CHECK(IsWindowEnabled(wt.hwnd), "SIB5A-9: EnableWindow(TRUE) re-enabled wt.hwnd");

    SetEvent(wt.done);
    WaitForSingleObject(hth, 5000);
    CloseHandle(hth);
    CloseHandle(wt.ready);
    CloseHandle(wt.done);

    /* Review #6 & #8: SetActiveWindow(NULL) returns NULL and changes nothing (Win11 26100); ShowWindow(SW_RESTORE) on still-active minimized window restores focus */
    SetActiveWindow(w1);
    SetFocus(w1);
    ShowWindow(w1, SW_SHOWMINIMIZED);
    ShowWindow(w1, SW_RESTORE);
    CHECK(GetActiveWindow() == w1 && GetFocus() == w1, "Review #8: SW_RESTORE on active minimized window must restore focus");
    HWND deactivated = SetActiveWindow(NULL);
    CHECK(deactivated == NULL && GetActiveWindow() == w1 && GetFocus() == w1, "Review #6: SetActiveWindow(NULL) changed something (prev=%p act=%p)", deactivated, GetActiveWindow());
    SetActiveWindow(w1);

    /* SIB5A-12 + Review #1: Thread exit cleans user32_ui_ext maps even when another thread owns BlockInput */
    BlockInput(TRUE);
    for (int i = 0; i < 8; i++) {
        HANDLE t = CreateThread(NULL, 0, ui_ext_exit_thread, NULL, 0, NULL);
        CHECK(t != NULL, "SIB5A-12 create thread failed");
        if (t) { WaitForSingleObject(t, 5000); CloseHandle(t); }
    }
    BlockInput(FALSE);

    DestroyWindow(w_child);
    DestroyWindow(w_msg);
    DestroyWindow(w_dis);
    DestroyWindow(w_noact);
    DestroyWindow(w2);
    DestroyWindow(w1);
}

int main(void)
{
    test_opengl_part_a();
    test_sib5a_1_dwp_race();
    test_ui_part_b();
    if (failures) {
        printf("WAVE_1352_UI_OPENGL_REG_P5 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_1352_UI_OPENGL_REG_P5 OK\n");
    return 0;
}
