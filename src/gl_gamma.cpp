/* The gamma ramp on an OpenGL window's back buffer right before eglSwapBuffers (gamma.h).
 * Runs in the surface's private helper EGLContext (swap_ctx) under swap_bind_lock so zero guest GL state is touched.
 * Blits the back buffer (single-sampled or MSAA) into a texture via FBO, then draws one fullscreen triangle through the LUT. */
#define GL_GLEXT_PROTOTYPES
#include "titania.h"
#include "gamma.h"
#include <GL/gl.h>
#include <GL/glext.h>
#include <new>
#include <stdint.h>
extern unsigned tt_gamma_gen;   /* gdi_misc.cpp: bumped under gamma_lock with RELEASE */

#define GL_GAMMA_FUNCS(X) \
    X(CreateShader) X(ShaderSource) X(CompileShader) X(GetShaderiv) X(DeleteShader) \
    X(CreateProgram) X(AttachShader) X(LinkProgram) X(GetProgramiv) X(DeleteProgram) \
    X(UseProgram) X(GetUniformLocation) X(Uniform1i) X(ActiveTexture) \
    X(GenTextures) X(BindTexture) X(TexParameteri) X(TexImage2D) X(TexSubImage2D) X(DeleteTextures) \
    X(GenFramebuffers) X(BindFramebuffer) X(FramebufferTexture2D) X(CheckFramebufferStatus) \
    X(BlitFramebuffer) X(DeleteFramebuffers) X(Disable) X(Viewport) X(DrawArrays) X(PixelStorei) X(GetError)

struct gl_gamma {
    bool ready = false, broken = false;
    GLuint prog = 0, pic = 0, lut = 0, fbo = 0, vao = 0;
    int w = 0, h = 0;
    unsigned ramp = 0;
#define X(n) decltype(&::gl##n) n = nullptr;
    GL_GAMMA_FUNCS(X)
#undef X
    PFNGLGENVERTEXARRAYSPROC GenVertexArrays = nullptr;
    PFNGLBINDVERTEXARRAYPROC BindVertexArray = nullptr;
};

static const char *const gl_gamma_vs =
    "#version 130\n"
    "void main() { gl_Position = vec4(vec2(gl_VertexID & 1, gl_VertexID >> 1) * 4.0 - 1.0, 0.0, 1.0); }\n";
static const char *const gl_gamma_fs =
    "#version 130\n"
    "uniform sampler2D pic;\n"
    "uniform sampler2D lut;\n"
    "out vec4 colour;\n"
    "void main() {\n"
    "    vec4 c = texelFetch(pic, ivec2(gl_FragCoord.xy), 0);\n"
    "    ivec3 idx = ivec3(clamp(c.rgb, 0.0, 1.0) * 255.0 + 0.5);\n"
    "    colour = vec4(texelFetch(lut, ivec2(idx.r, 0), 0).r,\n"
    "                  texelFetch(lut, ivec2(idx.g, 0), 0).g,\n"
    "                  texelFetch(lut, ivec2(idx.b, 0), 0).b, c.a);\n"
    "}\n";

static bool gl_gamma_init(gl_gamma *g, void *(*get_proc)(const char *))
{
#define X(n) if (!(g->n = (decltype(g->n))get_proc("gl" #n))) return false;
    GL_GAMMA_FUNCS(X)
#undef X
    g->GenVertexArrays = (PFNGLGENVERTEXARRAYSPROC)get_proc("glGenVertexArrays");
    g->BindVertexArray = (PFNGLBINDVERTEXARRAYPROC)get_proc("glBindVertexArray");
    GLuint vs = g->CreateShader(GL_VERTEX_SHADER), fs = g->CreateShader(GL_FRAGMENT_SHADER);
    if (!vs || !fs) { if (vs) g->DeleteShader(vs); if (fs) g->DeleteShader(fs); return false; }
    g->ShaderSource(vs, 1, &gl_gamma_vs, nullptr); g->CompileShader(vs);
    g->ShaderSource(fs, 1, &gl_gamma_fs, nullptr); g->CompileShader(fs);
    GLint okv = 0, okf = 0, okl = 0;
    g->GetShaderiv(vs, GL_COMPILE_STATUS, &okv);
    g->GetShaderiv(fs, GL_COMPILE_STATUS, &okf);
    if (okv && okf && (g->prog = g->CreateProgram())) {
        g->AttachShader(g->prog, vs); g->AttachShader(g->prog, fs);
        g->LinkProgram(g->prog);
        g->GetProgramiv(g->prog, GL_LINK_STATUS, &okl);
    }
    g->DeleteShader(vs); g->DeleteShader(fs);
    if (!okl) { if (g->prog) { g->DeleteProgram(g->prog); g->prog = 0; } return false; }
    g->GenTextures(1, &g->pic); g->GenTextures(1, &g->lut);
    g->GenFramebuffers(1, &g->fbo);
    if (!g->pic || !g->lut || !g->fbo) {
        if (g->fbo) g->DeleteFramebuffers(1, &g->fbo);
        if (g->pic) g->DeleteTextures(1, &g->pic);
        if (g->lut) g->DeleteTextures(1, &g->lut);
        g->DeleteProgram(g->prog); g->prog = g->pic = g->lut = g->fbo = 0;
        return false;
    }
    if (g->GenVertexArrays && g->BindVertexArray) { g->GenVertexArrays(1, &g->vao); g->BindVertexArray(g->vao); }
    g->Disable(GL_DITHER); g->Disable(GL_BLEND); g->Disable(GL_DEPTH_TEST);
    g->Disable(GL_STENCIL_TEST); g->Disable(GL_SCISSOR_TEST); g->Disable(GL_CULL_FACE);
    g->PixelStorei(GL_UNPACK_ALIGNMENT, 1);
    g->ActiveTexture(GL_TEXTURE0); g->BindTexture(GL_TEXTURE_2D, g->pic);
    g->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    g->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    g->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    g->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    g->ActiveTexture(GL_TEXTURE1); g->BindTexture(GL_TEXTURE_2D, g->lut);
    g->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_NEAREST);
    g->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_NEAREST);
    g->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_S, GL_CLAMP_TO_EDGE);
    g->TexParameteri(GL_TEXTURE_2D, GL_TEXTURE_WRAP_T, GL_CLAMP_TO_EDGE);
    g->TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, 256, 1, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);
    g->UseProgram(g->prog);
    g->Uniform1i(g->GetUniformLocation(g->prog, "pic"), 0);
    g->Uniform1i(g->GetUniformLocation(g->prog, "lut"), 1);
    return true;
}

void tt_gl_gamma_draw(gl_gamma **gp, void *(*get_proc)(const char *), int w, int h)
{
    if (!gp || !get_proc || w <= 0 || h <= 0) return;
    if (!*gp) *gp = new (std::nothrow) gl_gamma();
    gl_gamma *g = *gp;
    if (!g || g->broken) return;
    if (!g->ready) {
        g->ready = gl_gamma_init(g, get_proc);
        if (!g->ready) { g->broken = true; tt_log("opengl: no gamma ramp on this surface\n"); return; }
    }
    if (w != g->w || h != g->h) {
        for (int n = 0; n < 16 && g->GetError() != GL_NO_ERROR; n++) {}
        g->ActiveTexture(GL_TEXTURE0); g->BindTexture(GL_TEXTURE_2D, g->pic);
        g->TexImage2D(GL_TEXTURE_2D, 0, GL_RGBA8, w, h, 0, GL_RGBA, GL_UNSIGNED_BYTE, nullptr);
        const GLenum err = g->GetError();
        g->BindFramebuffer(GL_DRAW_FRAMEBUFFER, g->fbo);
        g->FramebufferTexture2D(GL_DRAW_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, g->pic, 0);
        const bool ok = err == GL_NO_ERROR && g->CheckFramebufferStatus(GL_DRAW_FRAMEBUFFER) == GL_FRAMEBUFFER_COMPLETE;
        g->BindFramebuffer(GL_DRAW_FRAMEBUFFER, 0);
        if (!ok) { g->w = g->h = 0; return; }
        g->Viewport(0, 0, w, h);
        g->w = w; g->h = h;
    }
    const unsigned cur = __atomic_load_n(&tt_gamma_gen, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!cur || g->ramp != cur, 0)) {
        uint8_t levels[3 * 256];
        const unsigned ramp = tt_gamma_table(levels);
        if (g->ramp != ramp || !ramp) {
            uint8_t rgba[256 * 4];
            for (int i = 0; i < 256; i++) {
                rgba[i * 4 + 0] = levels[i];
                rgba[i * 4 + 1] = levels[256 + i];
                rgba[i * 4 + 2] = levels[512 + i];
                rgba[i * 4 + 3] = 255;
            }
            g->ActiveTexture(GL_TEXTURE1); g->BindTexture(GL_TEXTURE_2D, g->lut);
            g->TexSubImage2D(GL_TEXTURE_2D, 0, 0, 0, 256, 1, GL_RGBA, GL_UNSIGNED_BYTE, rgba);
            g->ramp = ramp;
        }
    }
    g->BindFramebuffer(GL_READ_FRAMEBUFFER, 0);
    g->BindFramebuffer(GL_DRAW_FRAMEBUFFER, g->fbo);
    g->BlitFramebuffer(0, 0, w, h, 0, 0, w, h, GL_COLOR_BUFFER_BIT, GL_NEAREST);
    g->BindFramebuffer(GL_DRAW_FRAMEBUFFER, 0);
    g->DrawArrays(GL_TRIANGLES, 0, 3);
}

void tt_gl_gamma_free(gl_gamma *g) { delete g; }
