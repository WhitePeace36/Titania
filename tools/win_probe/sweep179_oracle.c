/*
 * sweep179_oracle.c - suite "q1440dw" (question 184): DirectWrite, when the program's own objects call the layout back.
 *   names   family and locale names of up to 16 M characters
 *   effect  a drawing effect whose AddRef or Release changes or measures the layout it is given to
 *   callback  an inline object (or trimming sign) that changes or measures the layout while the layout measures it: does the outer call
 *           give the values from before or after the change, and what do the nested calls return
 * The interfaces are called by their place in the table (dwrite.h is C++ only). Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <objbase.h>
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")

typedef struct { UINT32 start, len; } Range;
typedef struct { float left, top, width, widthws, height, lw, lh; UINT32 bidi, lines; } Metrics;
typedef struct { UINT32 pos, len; float left, top, width, height; UINT32 bidi; BOOL text, trimmed; } Hit;
typedef struct { float width, height, baseline; BOOL sideways; } ObjM;
typedef struct { float l, t, r, b; } Over;
typedef struct { UINT32 length, ws, nl; float height, baseline; BOOL trimmed; } LineM;
typedef struct { float width; USHORT length; USHORT bits; } Cluster;
typedef struct { int gran; UINT32 delim, count; } Trim;
#define VT(p, n, ...) ((HRESULT(WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(p))[n])
#define VR(t, p, n, ...) ((t(WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(p))[n])
static void *d_f; static BOOL dw(void)
{
    static const GUID iid = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } }; HMODULE m = LoadLibraryW(L"dwrite.dll"); PF(HRESULT, (WINAPI *mk))(int, const GUID *, void **) = m ? GET(m, "DWriteCreateFactory") : NULL;
    return mk && mk(0, &iid, &d_f) == S_OK;
}
static ULONG rel(void *p) { return p ? VR(ULONG, p, 2)(p) : 0; }
static const Range ALL = { 0, 0xFFFFFFFF };
static HRESULT format(const WCHAR *fam, const WCHAR *loc, float size, void **f) { *f = NULL; return VT(d_f, 15, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **)(d_f, fam, NULL, 400, 0, 5, size, loc, f); }
static const WCHAR TXT[] = L"abcd efgh ijkl mnop";
static void *layout(float w) { void *f, *l = NULL; if (format(L"Arial", L"en-us", 16, &f)) return NULL; VT(d_f, 18, const WCHAR *, UINT32, void *, float, float, void **)(d_f, TXT, 19, f, w, 200, &l); rel(f); return l; }

/* ==== names ==== */
static void grp_names(int arg)
{
    static const UINT32 ln[] = { 0, 1, 31, 32, 33, 84, 85, 86, 255, 32766, 32767, 32768, 65535, 65536, 1048575, 1048576, 1048577, 2097152, 16777216 }; static const char *const wn[] = { "CreateTextFormat.family", "CreateTextFormat.locale", "SetFontFamilyName", "SetLocaleName" }; int i, w; (void)arg; if (!dw()) { INFO("setup", "no dwrite"); return; }
    for (w = 0; w < 4; w++) for (i = 0; i < 19; i++) {
        WCHAR *s; void *f = NULL, *l = NULL; UINT32 n = 99, m = 99; HRESULT h2 = 0, h3 = -1; Metrics me; WCHAR *b; if (!CASE("%s.%lu", wn[w], ln[i])) continue;
        s = VirtualAlloc(NULL, (ln[i] + 1) * 2, MEM_COMMIT, PAGE_READWRITE); wmemset(s, L'x', ln[i]); b = VirtualAlloc(NULL, (ln[i] + 2) * 2, MEM_COMMIT, PAGE_READWRITE); memset(&me, 0, sizeof me);
        if (w < 2) { CALL(format(w ? L"Arial" : s, w ? s : L"en-us", 16, &f)); if (f) { n = VR(UINT32, f, w ? 26 : 20)(f); h2 = VT(f, w ? 27 : 21, WCHAR *, UINT32)(f, b, ln[i] + 1); VT(d_f, 18, const WCHAR *, UINT32, void *, float, float, void **)(d_f, TXT, 19, f, 500, 200, &l); } }
        else { l = layout(500); CALL(VT(l, w == 2 ? 31 : 41, const WCHAR *, Range)(l, s, ALL)); VT(l, w == 2 ? 45 : 56, UINT32, UINT32 *, Range *)(l, 0, &n, NULL); h2 = VT(l, w == 2 ? 46 : 57, UINT32, WCHAR *, UINT32, Range *)(l, 0, b, ln[i] + 1, NULL); }
        if (l) { LONGLONG r = g_ret; DWORD x = g_exc; QUIET(h3 = VT(l, 60, Metrics *)(l, &me)); if (g_exc) h3 = (HRESULT)g_exc; g_ret = r; g_exc = x; } (void)m;
        ROWST("length=%lu read back=%08lX same=%d; layout GetMetrics=%08lX width>0=%d", n, h2, !wcscmp(b, s), h3, me.width > 0); rel(l); rel(f); VirtualFree(s, 0, MEM_RELEASE); VirtualFree(b, 0, MEM_RELEASE);
    }
}

/* ==== what the callbacks do ==== */
enum { A_NONE, A_SIZE, A_WIDTH, A_METRICS, A_EFFECT_OFF, A_EFFECT_ELSE, A_INLINE_OFF, A_HIT, A_FAMILY, ACTS };
static const char *const an[] = { "does_nothing", "SetFontSize_40", "SetMaxWidth_60", "GetMetrics", "SetDrawingEffect_NULL", "SetDrawingEffect_elsewhere", "SetInlineObject_NULL", "HitTestPoint", "SetFontFamilyName" };
static void *c_l, *c_other; static int c_act, c_armed, c_left; static HRESULT c_hr; static float c_w;
static void act(int where)
{
    Metrics m; Hit h; BOOL a, b; Range half = { 0, 9 };
    if (where != c_armed || c_left <= 0) return; c_left--; c_hr = 0x7FFFFFFF;
    switch (c_act) {
    case A_NONE: c_hr = 0; break; case A_SIZE: c_hr = VT(c_l, 35, float, Range)(c_l, 40, ALL); break; case A_WIDTH: c_hr = VT(c_l, 28, float)(c_l, 60); break; case A_METRICS: memset(&m, 0, sizeof m); c_hr = VT(c_l, 60, Metrics *)(c_l, &m); c_w = m.width; break;
    case A_EFFECT_OFF: c_hr = VT(c_l, 38, void *, Range)(c_l, NULL, ALL); break; case A_EFFECT_ELSE: { Range t = { 12, 2 }; c_hr = VT(c_l, 38, void *, Range)(c_l, c_other, t); break; } case A_INLINE_OFF: c_hr = VT(c_l, 39, void *, Range)(c_l, NULL, ALL); break;
    case A_HIT: memset(&h, 0, sizeof h); c_hr = VT(c_l, 64, float, float, BOOL *, BOOL *, Hit *)(c_l, 30, 5, &a, &b, &h); c_w = h.left; break; case A_FAMILY: c_hr = VT(c_l, 31, const WCHAR *, Range)(c_l, L"Courier New", half); break;
    }
}
/* an object that is effect, inline object and trimming sign */
enum { W_ADDREF = 1, W_RELEASE, W_GETMETRICS, W_OVERHANG, W_BREAK, W_DRAW };
typedef struct { void **v; LONG refs; } Obj;
static HRESULT WINAPI o_qi(Obj *o, const GUID *g, void **p) { static const GUID in = { 0x8339FDE3, 0x106F, 0x47ab, { 0x83, 0x73, 0x1C, 0x62, 0x95, 0xEB, 0x10, 0xB3 } }; if (IsEqualGUID(g, &IID_IUnknown) || IsEqualGUID(g, &in)) { *p = o; o->refs++; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI o_add(Obj *o) { ULONG r = (ULONG)++o->refs; act(W_ADDREF); return r; }
static ULONG WINAPI o_rel(Obj *o) { ULONG r = (ULONG)--o->refs; act(W_RELEASE); return r; }
static HRESULT WINAPI o_draw(Obj *o, void *c, void *r, float x, float y, BOOL s, BOOL rtl, void *e) { (void)o; (void)c; (void)r; (void)x; (void)y; (void)s; (void)rtl; (void)e; act(W_DRAW); return S_OK; }
static HRESULT WINAPI o_met(Obj *o, ObjM *m) { (void)o; act(W_GETMETRICS); m->width = 25; m->height = 30; m->baseline = 20; m->sideways = FALSE; return S_OK; }
static HRESULT WINAPI o_over(Obj *o, Over *v) { (void)o; act(W_OVERHANG); v->l = v->t = v->r = v->b = 3; return S_OK; }
static HRESULT WINAPI o_brk(Obj *o, int *a, int *b) { (void)o; act(W_BREAK); *a = *b = 0; return S_OK; }
static void *o_vt[] = { o_qi, o_add, o_rel, o_draw, o_met, o_over, o_brk };
static Obj o_a = { o_vt, 1 }, o_b = { o_vt, 1 };
/* a text renderer that draws nothing; it hands inline objects on */
/* only what the table really has: Windows asks for IDWriteTextRenderer1 and calls it when it gets one */
static HRESULT WINAPI r_qi(void *t, const GUID *g, void **p) { static const GUID snap = { 0xeaf3a2da, 0xecf4, 0x4d24, { 0xb6, 0x44, 0xb3, 0x4f, 0x68, 0x42, 0x02, 0x4b } }, ren = { 0xef8a8135, 0x5cc6, 0x45fe, { 0x88, 0x25, 0xc5, 0xa0, 0x72, 0x4e, 0xb8, 0x19 } }; if (IsEqualGUID(g, &IID_IUnknown) || IsEqualGUID(g, &snap) || IsEqualGUID(g, &ren)) { *p = t; return S_OK; } *p = NULL; return E_NOINTERFACE; } static ULONG WINAPI r_ref(void *t) { (void)t; return 2; }
static HRESULT WINAPI r_snap(void *t, void *c, BOOL *b) { (void)t; (void)c; *b = FALSE; return S_OK; } static HRESULT WINAPI r_tr(void *t, void *c, float *m) { (void)t; (void)c; memset(m, 0, 24); m[0] = m[3] = 1; return S_OK; } static HRESULT WINAPI r_ppd(void *t, void *c, float *f) { (void)t; (void)c; *f = 1; return S_OK; }
static HRESULT WINAPI r_run(void *t, void *c, float x, float y, int m, const void *a, const void *b, void *e) { (void)t; (void)c; (void)x; (void)y; (void)m; (void)a; (void)b; (void)e; return S_OK; } static HRESULT WINAPI r_line(void *t, void *c, float x, float y, const void *u, void *e) { (void)t; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT WINAPI r_obj(void *t, void *c, float x, float y, void *o, BOOL s, BOOL rtl, void *e) { return VT(o, 3, void *, void *, float, float, BOOL, BOOL, void *)(o, c, t, x, y, s, rtl, e); }
static void *r_vt[] = { r_qi, r_ref, r_ref, r_snap, r_tr, r_ppd, r_run, r_line, r_line, r_obj }; static void **r_o = r_vt;

/* the outer calls */
enum { Q_METRICS, Q_OVERHANG, Q_POINT, Q_POSITION, Q_RANGE, Q_LINES, Q_CLUSTERS, Q_MINWIDTH, Q_DRAW, QS };
static const char *const qn[] = { "GetMetrics", "GetOverhangMetrics", "HitTestPoint", "HitTestTextPosition", "HitTestTextRange", "GetLineMetrics", "GetClusterMetrics", "DetermineMinWidth", "Draw" };
static int t10(float f) { return (int)(f * 10 + (f < 0 ? -0.5f : 0.5f)); }
static HRESULT ask(int q, void *l, char *o)
{
    HRESULT h = E_FAIL; Metrics m; Over v; Hit hm[8]; BOOL a = 0, b = 0; LineM lm[20]; Cluster cm[30]; UINT32 n = 0; float x = 0, y = 0; int i, s = 0; *o = 0; memset(&m, 0, sizeof m); memset(&v, 0, sizeof v); memset(hm, 0, sizeof hm); memset(lm, 0, sizeof lm); memset(cm, 0, sizeof cm);
    switch (q) {
    case Q_METRICS: h = VT(l, 60, Metrics *)(l, &m); sprintf(o, "width %d height %d lines %u", t10(m.widthws), t10(m.height), m.lines); break; case Q_OVERHANG: h = VT(l, 61, Over *)(l, &v); sprintf(o, "%d %d %d %d", t10(v.l), t10(v.t), t10(v.r), t10(v.b)); break;
    case Q_POINT: h = VT(l, 64, float, float, BOOL *, BOOL *, Hit *)(l, 50, 5, &a, &b, hm); sprintf(o, "pos %u left %d top %d width %d height %d", hm[0].pos, t10(hm[0].left), t10(hm[0].top), t10(hm[0].width), t10(hm[0].height)); break;
    case Q_POSITION: h = VT(l, 65, UINT32, BOOL, float *, float *, Hit *)(l, 8, FALSE, &x, &y, hm); sprintf(o, "x %d y %d left %d top %d width %d height %d", t10(x), t10(y), t10(hm[0].left), t10(hm[0].top), t10(hm[0].width), t10(hm[0].height)); break;
    case Q_RANGE: h = VT(l, 66, UINT32, UINT32, float, float, Hit *, UINT32, UINT32 *)(l, 0, 19, 0, 0, hm, 8, &n); sprintf(o, "n %u left %d width %d height %d", n, t10(hm[0].left), t10(hm[0].width), t10(hm[0].height)); break;
    case Q_LINES: h = VT(l, 59, LineM *, UINT32, UINT32 *)(l, lm, 20, &n); sprintf(o, "n %u height %d baseline %d", n, t10(lm[0].height), t10(lm[0].baseline)); break; case Q_CLUSTERS: h = VT(l, 62, Cluster *, UINT32, UINT32 *)(l, cm, 30, &n); for (i = 0; i < 30; i++) s += t10(cm[i].width); sprintf(o, "n %u sum %d", n, s); break;
    case Q_MINWIDTH: h = VT(l, 63, float *)(l, &x); sprintf(o, "%d", t10(x)); break; case Q_DRAW: h = VT(l, 58, void *, void *, float, float)(l, NULL, &r_o, 0, 0); strcpy(o, "-"); break;
    }
    return h;
}
static void *build(int sign, int effect)
{
    void *l = layout(sign ? 90.0f : 500.0f); Range at = { 5, 1 }; if (!l) return NULL; if (effect) return l;
    if (sign) { Trim t = { 1, 0, 0 }; VT(l, 5, int)(l, 1 /* no wrap */); VT(l, 9, const Trim *, void *)(l, &t, &o_a); } else VT(l, 39, void *, Range)(l, &o_a, at); return l;
}
static void apply(void *l, int a) { void *k = c_l; int s = c_act; c_l = l; c_act = a; c_left = 1; c_armed = -5; act(-5); c_left = 0; c_l = k; c_act = s; }
/* is the text o the one of a layout without the change, with it, or neither */
static const char *whose(int q, int sign, int a, const char *o)
{
    char x[200], y[200]; void *l; c_armed = 0; l = build(sign, 0); ask(q, l, x); rel(l); l = build(sign, 0); apply(l, a); ask(q, l, y); rel(l); return !strcmp(x, y) ? (!strcmp(x, o) ? "same either way" : "neither") : !strcmp(o, x) ? "from before" : !strcmp(o, y) ? "from after" : "neither";
}
static void grp_effect(int arg)
{
    static const char *const on[] = { "SetDrawingEffect.AddRef", "SetDrawingEffect_NULL.Release", "GetDrawingEffect.AddRef", "SetDrawingEffect_other.Release", "SetFontSize_part_of_the_range.AddRef", "GetMetrics.AddRef", "GetMetrics.Release", "layout_Release.Release" }; int k, a; (void)arg; if (!dw()) { INFO("setup", "no dwrite"); return; } c_other = &o_b;
    for (k = 0; k < 8; k++) for (a = 0; a < ACTS; a++) {
        Range r = { 2, 8 }, in = { 4, 2 }; void *l, *g = NULL; Metrics m; float sz = 0; HRESULT h2; char ran[60]; if (a == A_INLINE_OFF || (k == 7 && a != A_NONE && a != A_METRICS)) continue; if (!CASE("%s.%s", on[k], an[a])) continue;
        c_armed = 0; l = build(0, 1); if (k) { VT(l, 38, void *, Range)(l, &o_a, r); } if (k == 5 || k == 6) VT(l, 35, float, Range)(l, 17, in); c_l = l; c_act = a; c_left = 1; c_hr = 0x7FFFFFFE; c_armed = k == 0 || k == 2 || k == 4 || k == 5 ? W_ADDREF : W_RELEASE; memset(&m, 0, sizeof m);
        switch (k) { case 0: CALL(VT(l, 38, void *, Range)(l, &o_a, r)); break; case 1: CALL(VT(l, 38, void *, Range)(l, NULL, r)); break; case 2: CALL(VT(l, 53, UINT32, void **, Range *)(l, 3, &g, NULL)); break; case 3: CALL(VT(l, 38, void *, Range)(l, &o_b, r)); break; case 4: CALL(VT(l, 35, float, Range)(l, 20, in)); break; case 5: case 6: CALL(VT(l, 60, Metrics *)(l, &m)); break; default: CALL((LONG)rel(l)); }
        c_armed = 0; if (c_left) strcpy(ran, "not called"); else sprintf(ran, "%08lX", c_hr); if (k == 7) { ROWST("nested=%s", ran); continue; } { LONGLONG q = g_ret; DWORD x = g_exc; QUIET(h2 = VT(l, 60, Metrics *)(l, &m)); if (g_exc) h2 = (HRESULT)g_exc; VT(l, 50, UINT32, float *, Range *)(l, 3, &sz, NULL); g = NULL; VT(l, 53, UINT32, void **, Range *)(l, 3, &g, NULL); g_ret = q; g_exc = x; }
        ROWST("nested=%s; afterwards GetMetrics=%08lX width=%d height=%d lines=%lu size at 3=%d effect at 3=%s max width=%d", ran, h2, t10(m.width), t10(m.height), m.lines, t10(sz), !g ? "none" : g == &o_a ? "given" : "other", t10(m.lw)); rel(l);
    }
}
static void grp_inline(int arg)
{
    static const char *const cb[] = { "", "", "", "GetMetrics", "GetOverhangMetrics", "GetBreakConditions", "Draw" }; int s, q, c, a; if (!dw()) { INFO("setup", "no dwrite"); return; } c_other = &o_b;
    for (s = arg; s < 2; s++) for (c = W_GETMETRICS; c <= W_DRAW; c++) for (q = 0; q < QS; q++) for (a = 0; a < ACTS; a++) {
        void *l; char o[200], o2[200], ran[40]; HRESULT h2; LONGLONG r; DWORD x; int calls; if (s && (a == A_INLINE_OFF || c == W_BREAK)) continue; if (a == A_EFFECT_ELSE || a == A_FAMILY || (a == A_EFFECT_OFF && c != W_GETMETRICS)) continue;
        c_armed = 0; l = build(s, 0); c_l = l; c_act = A_NONE; c_left = 1000; c_armed = c; ask(q, l, o); calls = 1000 - c_left; c_armed = 0; rel(l); if (!calls) { if (a == A_NONE && CASE("%s.%s.%s.not_called", s ? "sign" : "inline", qn[q], cb[c])) { g_ret = 0; g_exc = 0; ROWST("-"); } continue; }
        if (!CASE("%s.%s.%s.%s", s ? "sign" : "inline", qn[q], cb[c], an[a])) continue;
        l = build(s, 0); c_l = l; c_act = a; c_left = 1; c_hr = 0; c_armed = c; o[0] = 0; CALL(ask(q, l, o)); r = g_ret; x = g_exc; c_armed = 0; if (c_left) strcpy(ran, "not called"); else sprintf(ran, "%08lX", c_hr); QUIET(h2 = ask(q, l, o2)); if (g_exc) h2 = (HRESULT)g_exc;
        g_ret = r; g_exc = x; { const char *w1 = a == A_NONE || x ? "-" : whose(q, s, a, o), *w2; char k1[30]; strcpy(k1, w1); w2 = a == A_NONE || x ? "-" : whose(q, s, a, o2); g_ret = r; g_exc = x; ROWST("nested=%s calls=%d; result %s: %s; asked again %08lX %s: %s", ran, calls, k1, o, h2, w2, o2); } rel(l);
    }
}
#ifndef Q_PART
static const Group groups[] = { { "names", grp_names, 0, 0, 15000 }, { "callback", grp_inline, 0, 0, 25000 }, { "effect", grp_effect, 0, 0, 44000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440dw"); }
#endif
