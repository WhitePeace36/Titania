/*
 * sweep356_oracle.c - suite "q1440x3d": X3DAudioCalculate of xaudio2_9.dll, a function that needs no sound device.
 *   pan      matrix for 2.0, 5.1 and 7.1 and others, azimuth 0 to 355 in steps of 5; elevation; inner radius     multi   emitters with several channels, with and without a cone
 *   other    Doppler, curves, LFE, reverb, delay, angles, orientation
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <math.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
#pragma pack(push, 1)
typedef struct { float x, y, z; } V3;
typedef struct { float ia, oa, iv, ov, il, ol, ir, or_; } Cone;
typedef struct { float d, v; } Pt;
typedef struct { Pt *p; UINT32 n; } Curve;
typedef struct { V3 front, top, pos, vel; Cone *cone; } Lst;
typedef struct { Cone *cone; V3 front, top, pos, vel; float ir, ira; UINT32 ch; float chr; float *az; Curve *vol, *lfe, *lpfd, *lpfr, *rev; float cds, dop; } Emt;
typedef struct { float *m, *delay; UINT32 src, dst; float lpfd, lpfr, rev, dop, ang, dist, vce, vcl; } Dsp;
#pragma pack(pop)
typedef HRESULT (__cdecl *Init)(UINT32, float, BYTE *); typedef void (__cdecl *Calc)(const BYTE *, const Lst *, const Emt *, UINT32, Dsp *);
static Init xi; static Calc xc; static const struct { const char *n; UINT32 mask, ch; } cf[] = { { "stereo", 0x3, 2 }, { "5.1", 0x3F, 6 }, { "7.1_surround", 0x63F, 8 }, { "7.1", 0xFF, 8 }, { "5.1_surround", 0x60F, 6 }, { "quad", 0x33, 4 }, { "surround", 0x107, 4 }, { "2.1", 0xB, 3 }, { "mono", 0x4, 1 }, { "4.1", 0x3B, 5 } };
static int ready(void) { HMODULE m = LoadLibraryW(L"xaudio2_9.dll"); xi = (Init)GET(m, "X3DAudioInitialize"); xc = (Calc)GET(m, "X3DAudioCalculate"); return xi && xc; }
static void base(Lst *l, Emt *e) { memset(l, 0, sizeof *l); memset(e, 0, sizeof *e); l->front.z = 1; l->top.y = 1; e->front.z = 1; e->top.y = 1; e->ch = 1; e->cds = 1; e->dop = 1; }
static void at(Emt *e, double az, double el, double r) { double a = az * 3.14159265358979 / 180, b = el * 3.14159265358979 / 180; e->pos.x = (float)(r * sin(a) * cos(b)); e->pos.z = (float)(r * cos(a) * cos(b)); e->pos.y = (float)(r * sin(b)); if (az == 0 || az == 180) e->pos.x = 0; if (az == 90 || az == 270) e->pos.z = 0; }
/* the matrix, one bracket for each speaker, thousandths rounded further to 4 digits */
static float mt[8 * 64], dl[64];
static void say_m(int src, int dst) { int i, j; for (i = 0; i < dst; i++) { SAY("%s", i ? " | " : " "); for (j = 0; j < src; j++) SAY("%s%.4f", j ? "," : "", mt[i * src + j]); } }
static void run(int c, const Lst *l, const Emt *e, UINT32 flags, int matrix)
{
    BYTE h[20]; Dsp d; HRESULT r; int i; memset(h, 0x55, sizeof h); r = xi(cf[c].mask, 343.5f, h); if (r) { SAY(" initialize=%08lX", r); return; } memset(&d, 0x44, sizeof d); for (i = 0; i < 8 * 64; i++) mt[i] = 77; for (i = 0; i < 64; i++) dl[i] = 77; d.m = mt; d.delay = dl; d.src = e->ch; d.dst = cf[c].ch; g_exc = 0;
    TRY xc(h, l, e, flags, &d); CATCH if (g_exc) { SAY(" exception=%08lX", g_exc); g_exc = 0; return; } if (matrix) say_m((int)e->ch, (int)cf[c].ch); if (matrix < 2) { if (flags & 2) { SAY(" delay"); for (i = 0; i < (int)cf[c].ch; i++) SAY(" %.4f", dl[i]); } if (flags & 4) SAY(" lpf direct=%.4f", d.lpfd); if (flags & 8) SAY(" lpf reverb=%.4f", d.lpfr); if (flags & 16) SAY(" reverb=%.4f", d.rev); if (flags & 32) SAY(" doppler=%.5f velocity emitter=%.4f listener=%.4f", d.dop, d.vce, d.vcl); if (flags & 64) SAY(" angle=%.4f", d.ang); SAY(" distance=%.4f", d.dist); }
}
static void grp_pan(int arg)
{
    int c, a, i, j; Lst l; Emt e; (void)arg; if (!ready()) { if (CASE("ready")) SKIPROW("no X3DAudioCalculate"); return; }
    for (c = 0; c < 10; c++) for (a = 0; a < 360; a += 5) if (CASE("%s.azimuth_%03d", cf[c].n, a)) { o_[0] = 0; base(&l, &e); at(&e, a, 0, 1); run(c, &l, &e, 1, 2); put_row(); }
    { static const double f[] = { 44, 44.9, 45, 45.1, 46, 89.9, 134, 134.9, 135, 135.1, 136, 179.9, 180.1, 224.9, 225.1, 29.9, 30.1, 109.9, 110.1, 0.1, 359.9 }; for (c = 0; c < 4; c++) for (a = 0; a < 21; a++) if (CASE("%s.fine.azimuth_%.1f", cf[c].n, f[a])) { o_[0] = 0; base(&l, &e); at(&e, f[a], 0, 1); run(c, &l, &e, 1, 2); put_row(); } }
    for (c = 0; c < 3; c++) for (i = -90; i <= 90; i += 15) for (a = 0; a < 360; a += 45) if (CASE("%s.elevation_%d.azimuth_%03d", cf[c].n, i, a)) { o_[0] = 0; base(&l, &e); at(&e, a, i, 1); run(c, &l, &e, 1, 2); put_row(); }
    { static const float ra[] = { 0, 0.78539816f, 1.57079633f }; for (c = 0; c < 3; c++) for (j = 0; j < 3; j++) for (i = 0; i < 9; i++) for (a = 0; a < 2; a++) if (CASE("%s.inner_radius_2.angle_%d.distance_%.2f.azimuth_%d", cf[c].n, j * 45, i * 0.25, a ? 90 : 20)) { o_[0] = 0; base(&l, &e); e.ir = 2; e.ira = ra[j]; at(&e, a ? 90 : 20, 0, i * 0.25); run(c, &l, &e, 1, 2); put_row(); } }
    for (c = 0; c < 3; c++) for (i = 0; i < 6; i++) if (CASE("%s.at_the_listener.%s", cf[c].n, i == 0 ? "distance_0" : i == 1 ? "distance_0.0001" : i == 2 ? "straight_above" : i == 3 ? "straight_below" : i == 4 ? "distance_0.5" : "distance_10")) { o_[0] = 0; base(&l, &e); if (i == 1) e.pos.x = 0.0001f; if (i == 2) e.pos.y = 1; if (i == 3) e.pos.y = -1; if (i == 4) e.pos.x = 0.5f; if (i == 5) e.pos.x = 10; run(c, &l, &e, 1, 2); put_row(); }
}
static void grp_multi(int arg)
{
    static float az2[2] = { -0.78539816f, 0.78539816f }, az2l[2] = { 0, 6.283185307f }, az6[6] = { -0.52f, 0.52f, 0, 6.283185307f, -1.92f, 1.92f }; static Cone cn = { 1.0f, 2.0f, 1.0f, 0.2f, 0.1f, 0.6f, 0.3f, 0.9f }; int c, i, a; Lst l; Emt e; (void)arg; if (!ready()) { if (CASE("ready")) SKIPROW("no X3DAudioCalculate"); return; }
    for (c = 0; c < 3; c++) for (i = 0; i < 8; i++) for (a = 0; a < 360; a += 45) if (CASE("%s.%s.azimuth_%03d", cf[c].n, i == 0 ? "2_channels" : i == 1 ? "2_channels.cone_turned_away" : i == 2 ? "2_channels.radius_0" : i == 3 ? "1_channel_and_LFE" : i == 4 ? "6_channels" : i == 5 ? "1_channel.cone_turned_away" : i == 6 ? "1_channel.cone_towards" : "2_channels.at_the_listener", a)) { o_[0] = 0; base(&l, &e); at(&e, a, 0, i == 7 ? 0 : 2); if (i != 5 && i != 6) { e.ch = i == 4 ? 6 : 2; e.chr = i == 2 ? 0 : 1; e.az = i == 3 ? az2l : i == 4 ? az6 : az2; } if (i == 1 || i == 5) { e.front.x = e.pos.x / 2; e.front.y = 0; e.front.z = e.pos.z / 2; e.cone = &cn; } if (i == 6) { e.front.x = -e.pos.x / 2; e.front.z = -e.pos.z / 2; e.cone = &cn; } run(c, &l, &e, 1 | 4 | 8 | 16, 1); put_row(); }
    for (c = 0; c < 2; c++) for (a = 0; a <= 180; a += 15) if (CASE("%s.cone.angle_%03d", c ? "listener" : "emitter", a)) { double r = a * 3.14159265358979 / 180; o_[0] = 0; base(&l, &e); e.pos.z = 1; if (c) { l.front.x = (float)sin(r); l.front.z = (float)cos(r); l.cone = &cn; } else { e.front.x = (float)sin(r); e.front.z = (float)-cos(r); e.cone = &cn; } run(0, &l, &e, 1 | 4 | 8 | 16 | 64, 1); put_row(); }
}
static void grp_other(int arg)
{
    static const float v[] = { 0, 10, 34.35f, 100, 171.75f, 300, 343, 343.5f, 344, 400, 687, 1000, -10, -100, -343.5f, -400, -1000 }; int i, k; Lst l; Emt e; (void)arg; if (!ready()) { if (CASE("ready")) SKIPROW("no X3DAudioCalculate"); return; }
    for (k = 0; k < 6; k++) for (i = 0; i < 17; i++) if (CASE("doppler.%s.towards_%g", k == 0 ? "emitter" : k == 1 ? "listener" : k == 2 ? "both" : k == 3 ? "emitter.scaler_0" : k == 4 ? "emitter.scaler_2" : "listener.scaler_0.5", v[i])) { o_[0] = 0; base(&l, &e); e.pos.z = 5; if (k == 0 || k >= 2) e.vel.z = -v[i]; if (k == 5) e.vel.z = 0; if (k == 1 || k == 2 || k == 5) l.vel.z = v[i]; if (k == 3) e.dop = 0; if (k == 4) e.dop = 2; if (k == 5) e.dop = 0.5f; run(0, &l, &e, 32, 0); put_row(); }
    if (CASE("doppler.at_the_same_place")) { o_[0] = 0; base(&l, &e); e.vel.z = 50; run(0, &l, &e, 32, 0); put_row(); }
    for (i = 0; i < 12; i++) if (CASE("distance_%.2f", i * i * 0.1)) { o_[0] = 0; base(&l, &e); e.pos.z = (float)(i * i * 0.1); run(1, &l, &e, 1 | 2 | 4 | 8 | 16 | 64, 1); put_row(); }
    for (i = 0; i < 4; i++) if (CASE("distance_4.scaler_%g", i == 0 ? 0.5 : i == 1 ? 2.0 : i == 2 ? 100.0 : 0.0)) { o_[0] = 0; base(&l, &e); e.pos.z = 4; e.cds = i == 0 ? 0.5f : i == 1 ? 2 : i == 2 ? 100.f : 0; run(1, &l, &e, 1 | 4 | 8 | 16, 1); put_row(); }
    for (i = 0; i < 9; i++) if (CASE("own_curve.distance_%.3f", i * 0.125)) { static Pt p[4] = { { 0, 1 }, { 0.5f, 0.5f }, { 0.5f, 0.25f }, { 1, 0 } }; static Curve c = { p, 4 }; o_[0] = 0; base(&l, &e); e.pos.z = (float)(i * 0.125); e.vol = e.lfe = e.lpfd = e.lpfr = e.rev = &c; run(1, &l, &e, 1 | 4 | 8 | 16 | 0x20000, 1); put_row(); }
    for (k = 0; k < 3; k++) for (i = 0; i < 2; i++) if (CASE("flags.%s.%s", k == 0 ? "ZEROCENTER" : k == 1 ? "REDIRECT_TO_LFE" : "both", i ? "azimuth_30" : "in_front")) { o_[0] = 0; base(&l, &e); at(&e, i ? 30 : 0, 0, 1); run(1, &l, &e, 1 | (k == 0 ? 0x10000 : k == 1 ? 0x20000 : 0x30000), 1); put_row(); }
    for (i = 0; i < 8; i++) if (CASE("delay.azimuth_%03d", i * 45)) { o_[0] = 0; base(&l, &e); at(&e, i * 45, 0, 1); run(0, &l, &e, 2, 0); put_row(); }
    for (i = 0; i < 6; i++) if (CASE("listener.%s", i == 0 ? "turned_right" : i == 1 ? "upside_down" : i == 2 ? "looks_up" : i == 3 ? "front_not_normal" : i == 4 ? "front_and_top_not_at_right_angles" : "moved")) { o_[0] = 0; base(&l, &e); at(&e, 60, 10, 1); if (i == 0) { l.front.x = 1; l.front.z = 0; } if (i == 1) l.top.y = -1; if (i == 2) { l.front.y = 1; l.front.z = 0; l.top.y = 0; l.top.z = -1; } if (i == 3) l.front.z = 3; if (i == 4) { l.front.y = 0.6f; l.front.z = 0.8f; } if (i == 5) l.pos.x = 0.5f; run(2, &l, &e, 1, 1); put_row(); }
    { static const UINT32 m[] = { 0, 1, 2, 4, 8, 3, 0x104, 0x33, 0x603, 0x3F, 0x7FFFFFFF, 0x3FFFF, 0x200000, 0x5, 0x30 }; for (i = 0; i < 15; i++) if (CASE("initialize.mask_%lX", (unsigned long)m[i])) { BYTE h[20]; HRESULT r; int j; o_[0] = 0; memset(h, 0x55, 20); g_exc = 0; TRY r = xi(m[i], 343.5f, h); SAY("%08lX", r); CATCH if (g_exc) { SAY("exception=%08lX", g_exc); g_exc = 0; } SAY(" handle="); for (j = 0; j < 20; j++) SAY("%02X", h[j]); put_row(); } }
    for (i = 0; i < 3; i++) if (CASE("initialize.speed_%s", i == 0 ? "0" : i == 1 ? "negative" : "tiny")) { BYTE h[20]; HRESULT r = 0; o_[0] = 0; g_exc = 0; TRY r = xi(3, i == 0 ? 0.f : i == 1 ? -5.f : 1e-40f, h); CATCH SAY("%08lX exception=%08lX", r, g_exc); g_exc = 0; put_row(); }
}
static const Group groups[] = { { "pan", grp_pan, 0, 0, 15000 }, { "multi", grp_multi, 0, 0, 10000 }, { "other", grp_other, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440x3d"); }
