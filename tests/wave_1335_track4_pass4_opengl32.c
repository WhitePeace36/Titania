/* Wave 1335: Track 4 Pass-4 audit fixes + Win11 10.0.26100 opengl32 parity regression test. */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <oleauto.h>
#include <objbase.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int failures = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); failures++; } \
} while (0)

#ifndef GL_MAJOR_VERSION
#define GL_MAJOR_VERSION 0x821B
#endif
#ifndef GL_MINOR_VERSION
#define GL_MINOR_VERSION 0x821C
#endif
#ifndef GL_DOUBLEBUFFER
#define GL_DOUBLEBUFFER 0x0C32
#endif
#ifndef GL_FRAMEBUFFER
#define GL_FRAMEBUFFER 0x8D40
#endif
#ifndef GL_READ_FRAMEBUFFER
#define GL_READ_FRAMEBUFFER 0x8CA8
#endif
#ifndef GL_RENDERBUFFER
#define GL_RENDERBUFFER 0x8D41
#endif
#ifndef GL_ARRAY_BUFFER
#define GL_ARRAY_BUFFER 0x8892
#endif
#ifndef GL_SYNC_GPU_COMMANDS_COMPLETE
#define GL_SYNC_GPU_COMMANDS_COMPLETE 0x9117
#endif
#ifndef WGL_CONTEXT_MAJOR_VERSION_ARB
#define WGL_CONTEXT_MAJOR_VERSION_ARB 0x2091
#define WGL_CONTEXT_MINOR_VERSION_ARB 0x2092
#define WGL_CONTEXT_FLAGS_ARB         0x2094
#define WGL_CONTEXT_PROFILE_MASK_ARB  0x9126
#define WGL_CONTEXT_FORWARD_COMPATIBLE_BIT_ARB 0x0002
#define WGL_CONTEXT_CORE_PROFILE_BIT_ARB       0x0001
#endif

typedef HGLRC (WINAPI *PFNWGLCREATECONTEXTATTRIBSARB)(HDC, HGLRC, const int *);
typedef BOOL  (WINAPI *PFNWGLMAKECONTEXTCURRENTARB)(HDC, HDC, HGLRC);
typedef void  (WINAPI *PFNGLBINDFRAMEBUFFER)(GLenum, GLuint);
typedef void  (WINAPI *PFNGLGENFRAMEBUFFERS)(GLsizei, GLuint *);
typedef void  (WINAPI *PFNGLDELETEFRAMEBUFFERS)(GLsizei, const GLuint *);
typedef void  (WINAPI *PFNGLBINDRENDERBUFFER)(GLenum, GLuint);
typedef void  (WINAPI *PFNGLGENBUFFERS)(GLsizei, GLuint *);
typedef void  (WINAPI *PFNGLBINDBUFFER)(GLenum, GLuint);
typedef void  (WINAPI *PFNGLDELETEBUFFERS)(GLsizei, const GLuint *);
typedef void *(WINAPI *PFNGLFENCESYNC)(GLenum, GLbitfield);
typedef GLboolean (WINAPI *PFNGLISSYNC)(void *);
typedef void  (WINAPI *PFNGLDELETESYNC)(void *);
typedef void  (WINAPI *PFNGLGETFRAMEBUFFERPARAMETERIV)(GLenum, GLenum, GLint *);

/* D3DKMTCreateDCFromMemory / DestroyDCFromMemory minimal definitions */
typedef struct {
    void *pMemory;
    UINT Format;
    UINT Width;
    UINT Height;
    UINT Pitch;
    HDC hDeviceDc;
    void *pColorTable;
    HDC hDc;
    HBITMAP hBitmap;
} KMT_CREATE_DC;
typedef struct {
    HDC hDc;
    HBITMAP hBitmap;
} KMT_DESTROY_DC;
typedef LONG (WINAPI *PFND3DKMTCREATEDCFROMMEMORY)(KMT_CREATE_DC *);
typedef LONG (WINAPI *PFND3DKMTDESTROYDCFROMMEMORY)(KMT_DESTROY_DC *);

static void test_pass4_mf_oleaut(void)
{
    /* P4-P2: SysAllocString / SysReAllocString (0-XMM fast path) */
    BSTR b = SysAllocString(L"Titania");
    CHECK(b != NULL && SysStringLen(b) == 7 && wcscmp(b, L"Titania") == 0, "SysAllocString failed");
    BOOL ok = SysReAllocString(&b, L"Wave1335_Pass4");
    CHECK(ok && b != NULL && SysStringLen(b) == 14 && wcscmp(b, L"Wave1335_Pass4") == 0, "SysReAllocString failed");
    SysFreeString(b);

    /* P4-S4: MFBeginCreateFile guest pointer probes (unwritable cancel -> E_POINTER, bad url -> E_INVALIDARG) */
    HMODULE mfplat = LoadLibraryA("mfplat.dll");
    if (mfplat) {
        typedef HRESULT (WINAPI *pfn_mf_startup)(ULONG, DWORD);
        typedef HRESULT (WINAPI *pfn_mf_shutdown)(void);
        typedef HRESULT (WINAPI *pfn_mf_begin_create_file)(DWORD, DWORD, DWORD, LPCWSTR, void *, void *, IUnknown **);
        pfn_mf_startup startup = (pfn_mf_startup)GetProcAddress(mfplat, "MFStartup");
        pfn_mf_shutdown shutdown = (pfn_mf_shutdown)GetProcAddress(mfplat, "MFShutdown");
        pfn_mf_begin_create_file bcf = (pfn_mf_begin_create_file)GetProcAddress(mfplat, "MFBeginCreateFile");
        if (startup && bcf) {
            startup(0x00020070, 0);
            HRESULT hr = bcf(1, 0, 0, L"C:\\nonexistent.bin", NULL, NULL, (IUnknown **)(uintptr_t)0x1000);
            CHECK(hr == E_POINTER, "MFBeginCreateFile bad cancel hr=%#lx", (unsigned long)hr);
            IUnknown *cancel = NULL;
            hr = bcf(1, 0, 0, (LPCWSTR)(uintptr_t)0x1000, NULL, NULL, &cancel);
            CHECK(hr == E_INVALIDARG, "MFBeginCreateFile bad url hr=%#lx", (unsigned long)hr);
            /* Unterminated 32768-WCHAR URL followed by PAGE_NOACCESS guard page -> E_INVALIDARG */
            SIZE_T url_bytes = 32768 * sizeof(WCHAR);
            char *blk = (char *)VirtualAlloc(NULL, url_bytes + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            if (blk) {
                DWORD old_prot = 0;
                VirtualProtect(blk + url_bytes, 4096, PAGE_NOACCESS, &old_prot);
                WCHAR *u = (WCHAR *)blk;
                for (SIZE_T i = 0; i < 32768; i++) u[i] = L'A';
                hr = bcf(1, 0, 0, u, NULL, NULL, &cancel);
                CHECK(hr == E_INVALIDARG, "MFBeginCreateFile 32768-char unterminated url hr=%#lx", (unsigned long)hr);
                VirtualFree(blk, 0, MEM_RELEASE);
            }
            if (shutdown) shutdown();
        }
        FreeLibrary(mfplat);
    }

    /* Review #13: waveOutGetPosition exact integer division for 96 kHz / 192 kHz (PCM + u-law codec path) */
    HMODULE winmm = LoadLibraryA("winmm.dll");
    if (winmm) {
        typedef struct { WORD wFormatTag, nChannels; DWORD nSamplesPerSec, nAvgBytesPerSec; WORD nBlockAlign, wBitsPerSample, cbSize; } WFX;
        typedef struct { UINT wType; union { DWORD ms, sample, cb; BYTE smpte[8]; } u; } MMT;
        typedef UINT (WINAPI *pfn_wo_open)(void **, UINT, const WFX *, DWORD_PTR, DWORD_PTR, DWORD);
        typedef UINT (WINAPI *pfn_wo_pos)(void *, MMT *, UINT);
        typedef UINT (WINAPI *pfn_wo_close)(void *);
        pfn_wo_open wo_open = (pfn_wo_open)GetProcAddress(winmm, "waveOutOpen");
        pfn_wo_pos wo_pos = (pfn_wo_pos)GetProcAddress(winmm, "waveOutGetPosition");
        pfn_wo_close wo_close = (pfn_wo_close)GetProcAddress(winmm, "waveOutClose");
        if (wo_open && wo_pos && wo_close) {
            const DWORD rates[2] = { 96000, 192000 };
            for (int ri = 0; ri < 2; ri++) {
                WFX fmts_t[2] = {
                    { 1 /* PCM */,   2, rates[ri], rates[ri] * 4, 4, 16, 0 },
                    { 7 /* MULAW */, 1, rates[ri], rates[ri],     1,  8, 0 },
                };
                for (int fi = 0; fi < 2; fi++) {
                    void *hwo = NULL;
                    if (wo_open(&hwo, (UINT)-1 /* WAVE_MAPPER */, &fmts_t[fi], 0, 0, 0) == 0 && hwo) {
                        MMT mt = { 2 /* TIME_SAMPLES */, {0} };
                        CHECK(wo_pos(hwo, &mt, sizeof(mt)) == 0 && mt.wType == 2 && mt.u.sample == 0,
                              "waveOutGetPosition(tag=%u %lu Hz TIME_SAMPLES) failed", fmts_t[fi].wFormatTag, (unsigned long)rates[ri]);
                        mt.wType = 4 /* TIME_BYTES */; mt.u.cb = 0xdeadbeef;
                        CHECK(wo_pos(hwo, &mt, sizeof(mt)) == 0 && mt.wType == 4 && mt.u.cb == 0,
                              "waveOutGetPosition(tag=%u %lu Hz TIME_BYTES) failed", fmts_t[fi].wFormatTag, (unsigned long)rates[ri]);
                        wo_close(hwo);
                    }
                }
            }
        }
        FreeLibrary(winmm);
    }
}

static void test_opengl_core_and_wgl(void)
{
    /* glGetError without a current context -> GL_INVALID_OPERATION (0x0502) */
    CHECK(glGetError() == GL_INVALID_OPERATION, "glGetError without context != GL_INVALID_OPERATION");

    /* wglMakeCurrent(NULL, NULL) when no context is current -> FALSE + ERROR_INVALID_HANDLE */
    SetLastError(0xdeadbeef);
    CHECK(!wglMakeCurrent(NULL, NULL), "wglMakeCurrent(NULL, NULL) without ctx should fail");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "wglMakeCurrent(NULL, NULL) err=%lu", (unsigned long)GetLastError());

    HWND hwnd = CreateWindowA("static", "w1335_gl", WS_OVERLAPPEDWINDOW, 0, 0, 128, 128, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowA failed");
    HDC hdc = GetDC(hwnd);
    CHECK(hdc != NULL, "GetDC failed");

    /* ChoosePixelFormat: PFD_DEPTH_DONTCARE + cStencilBits=0 prefers cDepthBits==0 */
    PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER | PFD_DEPTH_DONTCARE,
                                  PFD_TYPE_RGBA, 24 };
    pfd.cDepthBits = 24;
    int pf_nd = ChoosePixelFormat(hdc, &pfd);
    CHECK(pf_nd > 0, "ChoosePixelFormat PFD_DEPTH_DONTCARE failed");
    PIXELFORMATDESCRIPTOR desc = {0};
    DescribePixelFormat(hdc, pf_nd, sizeof(desc), &desc);
    CHECK(desc.cDepthBits == 0, "PFD_DEPTH_DONTCARE gave cDepthBits=%u", desc.cDepthBits);

    /* ChoosePixelFormat: PFD_DRAW_TO_BITMAP ignored when cleared */
    PIXELFORMATDESCRIPTOR bpfd = { sizeof(bpfd), 1, PFD_DRAW_TO_BITMAP, PFD_TYPE_RGBA };
    int bpf = ChoosePixelFormat(hdc, &bpfd);
    CHECK(bpf > 0, "ChoosePixelFormat PFD_DRAW_TO_BITMAP failed");
    DescribePixelFormat(hdc, bpf, sizeof(desc), &desc);
    CHECK((desc.dwFlags & PFD_DRAW_TO_BITMAP) != 0, "bitmap flag not set");
    desc.dwFlags &= ~PFD_DRAW_TO_BITMAP;
    int bpf2 = ChoosePixelFormat(hdc, &desc);
    CHECK(bpf2 == bpf, "clearing PFD_DRAW_TO_BITMAP changed format %d -> %d", bpf, bpf2);

    /* Standard double-buffered format */
    PIXELFORMATDESCRIPTOR dbl = { sizeof(dbl), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER,
                                  PFD_TYPE_RGBA, 24 };
    int pf = ChoosePixelFormat(hdc, &dbl);
    CHECK(pf > 0 && SetPixelFormat(hdc, pf, &dbl), "SetPixelFormat dbl failed");

    HGLRC ctx = wglCreateContext(hdc);
    CHECK(ctx != NULL && wglMakeCurrent(hdc, ctx), "wglCreateContext/wglMakeCurrent failed");

    /* wglGetProcAddress rejects GL 1.0/1.1 core exports */
    CHECK(wglGetProcAddress("glEnable") == NULL, "wglGetProcAddress(glEnable) should be NULL");
    CHECK(wglGetProcAddress("glBlendBarrierNV") == NULL ||
          strstr((const char *)glGetString(GL_EXTENSIONS), "GL_NV_blend_equation_advanced") != NULL,
          "glBlendBarrierNV returned without extension");

    /* wglCopyContext: copies requested mask, rejects current dst with ERROR_INVALID_HANDLE */
    glEnable(GL_DEPTH_TEST);
    glDepthFunc(GL_GREATER);
    HGLRC ctx2 = wglCreateContext(hdc);
    CHECK(ctx2 != NULL, "ctx2 create failed");
    CHECK(wglCopyContext(ctx, ctx2, GL_ENABLE_BIT), "wglCopyContext GL_ENABLE_BIT failed");
    CHECK(wglMakeCurrent(hdc, ctx2), "make ctx2 current failed");
    CHECK(glIsEnabled(GL_DEPTH_TEST) == GL_TRUE, "ctx2 GL_DEPTH_TEST not copied");
    GLint df = 0;
    glGetIntegerv(GL_DEPTH_FUNC, &df);
    CHECK(df == GL_LESS, "ctx2 GL_DEPTH_FUNC unexpectedly changed to %#x", df);
    SetLastError(0xdeadbeef);
    CHECK(!wglCopyContext(ctx, ctx2, GL_ALL_ATTRIB_BITS), "wglCopyContext to current dst should fail");
    CHECK(GetLastError() == ERROR_INVALID_HANDLE, "wglCopyContext current dst err=%lu", (unsigned long)GetLastError());
    CHECK(wglMakeCurrent(hdc, ctx), "rebind ctx failed");
    CHECK(wglCopyContext(ctx, ctx2, GL_ALL_ATTRIB_BITS), "wglCopyContext ALL failed");
    CHECK(wglMakeCurrent(hdc, ctx2), "rebind ctx2 failed");
    glGetIntegerv(GL_DEPTH_FUNC, &df);
    CHECK(df == GL_GREATER, "ctx2 GL_DEPTH_FUNC after ALL copy=%#x", df);
    wglDeleteContext(ctx2);

    /* Strict FBO/RBO implicit binding check in compat context */
    CHECK(wglMakeCurrent(hdc, ctx), "rebind ctx failed");
    PFNGLBINDFRAMEBUFFER pBindFBO = (PFNGLBINDFRAMEBUFFER)wglGetProcAddress("glBindFramebuffer");
    PFNGLGENFRAMEBUFFERS pGenFBO = (PFNGLGENFRAMEBUFFERS)wglGetProcAddress("glGenFramebuffers");
    PFNGLDELETEFRAMEBUFFERS pDelFBO = (PFNGLDELETEFRAMEBUFFERS)wglGetProcAddress("glDeleteFramebuffers");
    PFNGLBINDRENDERBUFFER pBindRBO = (PFNGLBINDRENDERBUFFER)wglGetProcAddress("glBindRenderbuffer");
    if (pBindFBO && pGenFBO && pDelFBO && pBindRBO) {
        while (glGetError() != GL_NO_ERROR) {}
        pBindFBO(GL_FRAMEBUFFER, 1);
        CHECK(glGetError() == GL_INVALID_OPERATION, "implicit glBindFramebuffer(1) should fail with 0x502");
        pBindRBO(GL_RENDERBUFFER, 1);
        CHECK(glGetError() == GL_INVALID_OPERATION, "implicit glBindRenderbuffer(1) should fail with 0x502");
        GLuint fbo = 0;
        pGenFBO(1, &fbo);
        CHECK(fbo == 1 && glGetError() == GL_NO_ERROR, "glGenFramebuffers got %u", fbo);
        pBindFBO(GL_FRAMEBUFFER, fbo);
        CHECK(glGetError() == GL_NO_ERROR, "valid glBindFramebuffer failed");
        pBindFBO(GL_FRAMEBUFFER, 0);
        pDelFBO(1, &fbo);
    }

    /* GLsync sequential IDs + error ordering */
    PFNGLFENCESYNC pFenceSync = (PFNGLFENCESYNC)wglGetProcAddress("glFenceSync");
    PFNGLISSYNC pIsSync = (PFNGLISSYNC)wglGetProcAddress("glIsSync");
    PFNGLDELETESYNC pDeleteSync = (PFNGLDELETESYNC)wglGetProcAddress("glDeleteSync");
    if (pFenceSync && pIsSync && pDeleteSync) {
        HGLRC s1 = wglCreateContext(hdc), s2 = wglCreateContext(hdc);
        CHECK(s1 && s2 && wglMakeCurrent(hdc, s1), "sync ctxs failed");
        void *sy1 = pFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE, 0);
        CHECK(sy1 == (void *)(uintptr_t)1 && pIsSync(sy1), "sync1=%p", sy1);
        /* wglShareLists on already-used current context with no objects preserves GL state */
        CHECK(wglMakeCurrent(hdc, s2), "make s2 current failed");
        glViewport(0, 0, 77, 88);
        glClearColor(0.25f, 0.5f, 0.75f, 1.0f);
        CHECK(wglShareLists(s1, s2), "wglShareLists(s1, current s2) failed");
        CHECK(pIsSync(sy1), "sy1 not visible in s2 after wglShareLists");
        GLint vp[4] = {0};
        glGetIntegerv(GL_VIEWPORT, vp);
        CHECK(vp[2] == 77 && vp[3] == 88, "viewport not preserved after wglShareLists: %d,%d", vp[2], vp[3]);
        /* Cannot overwrite non-empty share group */
        HGLRC s3 = wglCreateContext(hdc);
        CHECK(s3 && !wglShareLists(s3, s2), "wglShareLists into non-empty s2 should fail");
        /* glGetError ordering: earlier GL_INVALID_ENUM wins over glDeleteSync(bogus) */
        GLint tmp = 0;
        glGetIntegerv(0xdeadbeef, &tmp);
        pDeleteSync((void *)(uintptr_t)0xdeadbeef);
        CHECK(glGetError() == GL_INVALID_ENUM, "error order 1 failed");
        CHECK(glGetError() == GL_NO_ERROR, "error clear 1 failed");
        pDeleteSync(sy1);
        wglDeleteContext(s3);
        wglDeleteContext(s2);
        wglDeleteContext(s1);
    }

    /* wglCreateContextAttribsARB exact version reporting + single-buffered mismatch */
    CHECK(wglMakeCurrent(hdc, ctx), "rebind ctx failed");
    PFNWGLCREATECONTEXTATTRIBSARB pCreateAttribs = (PFNWGLCREATECONTEXTATTRIBSARB)wglGetProcAddress("wglCreateContextAttribsARB");
    PFNWGLMAKECONTEXTCURRENTARB pMakeCurARB = (PFNWGLMAKECONTEXTCURRENTARB)wglGetProcAddress("wglMakeContextCurrentARB");
    PFNGLGETFRAMEBUFFERPARAMETERIV pGetFbp = (PFNGLGETFRAMEBUFFERPARAMETERIV)wglGetProcAddress("glGetFramebufferParameteriv");
    if (pCreateAttribs && pMakeCurARB) {
        const int a32[] = { WGL_CONTEXT_MAJOR_VERSION_ARB, 3, WGL_CONTEXT_MINOR_VERSION_ARB, 2,
                            WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB, 0 };
        HGLRC c32 = pCreateAttribs(hdc, NULL, a32);
        CHECK(c32 != NULL && wglMakeCurrent(hdc, c32), "3.2 core ctx failed");
        GLint maj = 0, min = 0;
        glGetIntegerv(GL_MAJOR_VERSION, &maj);
        glGetIntegerv(GL_MINOR_VERSION, &min);
        CHECK(maj == 3 && min == 2, "3.2 core reported %d.%d", maj, min);
        wglDeleteContext(c32);

        /* Single-buffered window + mismatch rejection */
        HWND hw_sb = CreateWindowA("static", "sb", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
        HDC dc_sb = GetDC(hw_sb);
        PIXELFORMATDESCRIPTOR sbpfd = { sizeof(sbpfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL, PFD_TYPE_RGBA, 24 };
        int pf_sb = ChoosePixelFormat(dc_sb, &sbpfd);
        CHECK(pf_sb > 0 && SetPixelFormat(dc_sb, pf_sb, &sbpfd), "SetPixelFormat sb failed");
        HGLRC c_sb = pCreateAttribs(dc_sb, ctx, NULL);
        CHECK(c_sb != NULL, "c_sb create failed");
        SetLastError(0xdeadbeef);
        CHECK(!pMakeCurARB(hdc, dc_sb, c_sb), "mixed dbl/sb wglMakeContextCurrentARB should fail");
        CHECK(GetLastError() == ERROR_INVALID_PIXEL_FORMAT, "mixed err=%lu", (unsigned long)GetLastError());
        CHECK(pMakeCurARB(dc_sb, dc_sb, c_sb), "sb wglMakeContextCurrentARB failed");
        GLint dbuf = -1, drawb = 0;
        if (pGetFbp) pGetFbp(GL_READ_FRAMEBUFFER, GL_DOUBLEBUFFER, &dbuf);
        glGetIntegerv(GL_DRAW_BUFFER, &drawb);
        CHECK((!pGetFbp || dbuf == GL_FALSE) && drawb == GL_FRONT, "sb dbuf=%d drawb=%#x", dbuf, drawb);
        wglDeleteContext(c_sb);
        ReleaseDC(hw_sb, dc_sb);
        DestroyWindow(hw_sb);
    }

    /* HWND_MESSAGE window GL context + dummy-created context bound to real visible window (Review #3) */
    HWND hmsg = CreateWindowA("static", "msg", 0, 0, 0, 32, 32, HWND_MESSAGE, NULL, NULL, NULL);
    if (hmsg) {
        HDC mdc = GetDC(hmsg);
        int mpf = ChoosePixelFormat(mdc, &dbl);
        CHECK(mpf > 0 && SetPixelFormat(mdc, mpf, &dbl), "HWND_MESSAGE SetPixelFormat failed");
        HGLRC mctx = wglCreateContext(mdc);
        CHECK(mctx != NULL && wglMakeCurrent(mdc, mctx), "HWND_MESSAGE wglMakeCurrent failed");
        glClear(GL_COLOR_BUFFER_BIT);
        glFinish();
        CHECK(glGetError() == GL_NO_ERROR, "HWND_MESSAGE glFinish err");
        CHECK(SwapBuffers(mdc), "HWND_MESSAGE SwapBuffers failed");
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(mctx);

        /* Context created on HWND_MESSAGE, never bound to HWND_MESSAGE, then bound to real visible window */
        HGLRC dummy_ctx = wglCreateContext(mdc);
        CHECK(dummy_ctx != NULL && wglMakeCurrent(hdc, dummy_ctx), "dummy->real wglMakeCurrent failed");
        glClearColor(0.0f, 1.0f, 0.0f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        glFinish();
        UINT px = 0;
        glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, &px);
        CHECK(((px >> 8) & 0xff) >= 0xf0 && (px & 0xff) <= 0x0f, "dummy->real pixel=%#x", px);
        CHECK(SwapBuffers(hdc), "dummy->real SwapBuffers failed");
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(dummy_ctx);

        ReleaseDC(hmsg, mdc);
        DestroyWindow(hmsg);
    }

    /* DestroyWindow while current keeps cur_ctx + GL_NO_ERROR; GetPixelFormat(destroyed) -> ERROR_INVALID_PIXEL_FORMAT */
    CHECK(wglMakeCurrent(hdc, ctx), "rebind ctx before destroy failed");
    DestroyWindow(hwnd);
    CHECK(wglGetCurrentContext() == ctx, "DestroyWindow cleared cur_ctx");
    SetLastError(0xdeadbeef);
    CHECK(!wglMakeCurrent(hdc, ctx) && GetLastError() == ERROR_TRANSFORM_NOT_SUPPORTED, "rebind destroyed dc err=%lu", (unsigned long)GetLastError());   /* (recorded: sweep112 wgl.current_window_destroyed) */
    CHECK(wglGetCurrentContext() == ctx, "failed wglMakeCurrent cleared cur_ctx");
    glClear(GL_COLOR_BUFFER_BIT);
    glFinish();
    CHECK(glGetError() == GL_NO_ERROR, "glClear after DestroyWindow failed");
    SetLastError(0xdeadbeef);
    CHECK(GetPixelFormat(hdc) == 0 && GetLastError() == ERROR_INVALID_PIXEL_FORMAT, "GetPixelFormat(destroyed) err=%lu", (unsigned long)GetLastError());
    CHECK(wglMakeCurrent(NULL, NULL), "final unbind failed");
    wglDeleteContext(ctx);
}

static void test_opengl_bitmap_and_kmt(void)
{
    /* 16-bit X1R5G5B5 bitmap rendering */
    HDC hdc = CreateCompatibleDC(NULL);
    BITMAPINFO bmi = {0};
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biCompression = BI_RGB;
    bmi.bmiHeader.biWidth = 4;
    bmi.bmiHeader.biHeight = -4;
    bmi.bmiHeader.biBitCount = 16;
    USHORT *px16 = NULL;
    HBITMAP bmp16 = CreateDIBSection(NULL, &bmi, DIB_RGB_COLORS, (void **)&px16, NULL, 0);
    HGDIOBJ old = SelectObject(hdc, bmp16);
    CHECK(wglCreateContext(hdc) == NULL, "wglCreateContext before SetPixelFormat on memDC should fail");

    PIXELFORMATDESCRIPTOR req16 = { sizeof(req16), 1, PFD_DRAW_TO_BITMAP | PFD_SUPPORT_OPENGL | PFD_DEPTH_DONTCARE,
                                    PFD_TYPE_RGBA, 16 };
    int pf16 = ChoosePixelFormat(hdc, &req16);
    PIXELFORMATDESCRIPTOR desc = {0};
    DescribePixelFormat(hdc, pf16, sizeof(desc), &desc);
    CHECK(pf16 > 0 && desc.cColorBits == 16 && desc.cRedBits == 5 && desc.cRedShift == 10 && desc.cGreenShift == 5,
          "16-bit bitmap PFD mismatch: bits=%u r=%u rsh=%u gsh=%u", desc.cColorBits, desc.cRedBits, desc.cRedShift, desc.cGreenShift);
    CHECK(SetPixelFormat(hdc, pf16, &req16), "SetPixelFormat 16-bit failed");
    HGLRC rc16 = wglCreateContext(hdc);
    CHECK(rc16 != NULL && wglMakeCurrent(hdc, rc16), "16-bit wglMakeCurrent failed");
    glClearColor(1.0f, 1.0f, 1.0f, 1.0f);
    glClear(GL_COLOR_BUFFER_BIT);
    glFinish();
    CHECK(px16[0] == 0x7fff && px16[1] == 0x7fff, "16-bit clear got %#x %#x", px16[0], px16[1]);
    /* Review #1: wglShareLists rejects bitmap vs window context */
    HWND htmp = CreateWindowA("static", "sh_chk", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    if (htmp) {
        HDC wdc = GetDC(htmp);
        PIXELFORMATDESCRIPTOR wpfd = { sizeof(wpfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 24 };
        int wpf = ChoosePixelFormat(wdc, &wpfd);
        if (wpf > 0 && SetPixelFormat(wdc, wpf, &wpfd)) {
            HGLRC wrc = wglCreateContext(wdc);
            if (wrc) {
                SetLastError(0xdeadbeef);
                CHECK(!wglShareLists(wrc, rc16) && GetLastError() == ERROR_INVALID_PIXEL_FORMAT,
                      "wglShareLists(win, bmp) should fail with ERROR_INVALID_PIXEL_FORMAT, err=%lu", (unsigned long)GetLastError());
                wglDeleteContext(wrc);
            }
        }
        ReleaseDC(htmp, wdc);
        DestroyWindow(htmp);
    }
    wglDeleteContext(rc16);
    SelectObject(hdc, old);
    DeleteObject(bmp16);
    DeleteDC(hdc);

    /* Review #7: HDC handle reuse must NOT inherit stale pixel format across 130 CreateCompatibleDC/DeleteDC cycles */
    for (int cyc = 0; cyc < 130; cyc++) {
        HDC rdc = CreateCompatibleDC(NULL);
        CHECK(rdc != NULL, "cycle %d CreateCompatibleDC failed", cyc);
        if (rdc) {
            int init_pf = GetPixelFormat(rdc);
            if (init_pf != 0) {
                CHECK(init_pf == 0, "cycle %d recycled HDC %p kept stale pixel format %d", cyc, rdc, init_pf);
                DeleteDC(rdc);
                break;
            }
            CHECK(SetPixelFormat(rdc, pf16, &req16) && GetPixelFormat(rdc) == pf16,
                  "cycle %d SetPixelFormat failed", cyc);
            DeleteDC(rdc);
        }
    }

    /* D3DKMTCreateDCFromMemory direct memory rendering */
    HMODULE gdi32 = GetModuleHandleA("gdi32.dll");
    PFND3DKMTCREATEDCFROMMEMORY pCreateKmt = (PFND3DKMTCREATEDCFROMMEMORY)GetProcAddress(gdi32, "D3DKMTCreateDCFromMemory");
    PFND3DKMTDESTROYDCFROMMEMORY pDestroyKmt = (PFND3DKMTDESTROYDCFROMMEMORY)GetProcAddress(gdi32, "D3DKMTDestroyDCFromMemory");
    if (pCreateKmt && pDestroyKmt) {
        UINT kpx[4 * 4];
        memset(kpx, 0xcd, sizeof(kpx));
        KMT_CREATE_DC kc = {0};
        kc.pMemory = kpx; kc.Format = 21 /* D3DDDIFMT_A8R8G8B8 */; kc.Width = 4; kc.Height = 4; kc.Pitch = 16;
        kc.hDeviceDc = CreateCompatibleDC(NULL);
        LONG st = pCreateKmt(&kc);
        DeleteDC(kc.hDeviceDc);
        CHECK(st == 0 && kc.hDc != NULL, "D3DKMTCreateDCFromMemory failed st=%#lx", (unsigned long)st);
        if (st == 0 && kc.hDc) {
            int cnt = DescribePixelFormat(kc.hDc, 0, 0, NULL);
            int kpf = 0;
            for (int i = 1; i <= cnt; i++) {
                PIXELFORMATDESCRIPTOR d = {0};
                DescribePixelFormat(kc.hDc, i, sizeof(d), &d);
                if ((d.dwFlags & PFD_DRAW_TO_BITMAP) && (d.dwFlags & PFD_SUPPORT_OPENGL) && d.cColorBits == 32 && d.cAlphaBits > 0) {
                    kpf = i; break;
                }
            }
            CHECK(kpf > 0 && SetPixelFormat(kc.hDc, kpf, NULL), "KMT SetPixelFormat failed");
            HGLRC krc = wglCreateContext(kc.hDc);
            CHECK(krc != NULL && wglMakeCurrent(kc.hDc, krc), "KMT wglMakeCurrent failed");
            glClearColor((float)0x44 / 0xff, (float)0x33 / 0xff, (float)0x22 / 0xff, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            glFinish();
            CHECK((kpx[0] & 0xffffff) == 0x443322, "KMT clear got %#x", kpx[0]);
            memset(kpx, 0xa5, sizeof(kpx));
            UINT rpx = 0;
            glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, &rpx);
            CHECK((rpx & 0xffffff) == 0xa5a5a5, "KMT direct-mem readback got %#x", rpx);
            wglDeleteContext(krc);
            KMT_DESTROY_DC kd = { kc.hDc, kc.hBitmap };
            pDestroyKmt(&kd);
        }
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_pass4_mf_oleaut();
    test_opengl_core_and_wgl();
    test_opengl_bitmap_and_kmt();
    CoUninitialize();
    if (failures) {
        printf("WAVE_1335_TRACK4_PASS4_OPENGL32 FAILED (%d)\n", failures);
        return 1;
    }
    printf("WAVE_1335_TRACK4_PASS4_OPENGL32 OK\n");
    return 0;
}
