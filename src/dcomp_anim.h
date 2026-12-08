/*
 * dcomp.cpp's animation functions (IDCompositionAnimation): segments over the seconds since the animation began, and
 * the values of properties that may follow one. A property takes a copy of the animation (as documented: later
 * changes of the object do not reach it), so a curve in use never changes and is shared.
 */
#pragma once
#include <math.h>
#include <stdint.h>
#include <algorithm>
#include <memory>
#include <vector>

namespace tt_dcomp {

constexpr int64_t never = INT64_MAX, not_begun = INT64_MIN;

struct Curve {
    enum Kind { CUBIC, SINUS, REPEAT, END };
    /* at: where it takes effect, until the next one. CUBIC: the coefficients of 1 t t^2 t^3 (t from `at`); SINUS: bias,
     * amplitude, frequency (Hz), phase (degrees); REPEAT: how long a piece before `at` repeats; END: the last value */
    struct Seg { double at; Kind kind; double k[4]; };
    std::vector<Seg> segs;      /* at ascending */
    int64_t begin = not_begun;  /* SetAbsoluteBeginTime (QPC) */

    /* the segment in effect at t among the first n, -1: none yet */
    int find(double t, int n) const
    {
        int lo = 0;
        while (lo < n) { int m = (lo + n) / 2; if (segs[(size_t)m].at <= t) lo = m + 1; else n = m; }
        return lo - 1;
    }
    /* the value at t; false: before the first segment */
    bool value(double t, float *out) const
    {
        double v = 0;
        for (int i = (int)segs.size();;) {
            i = find(t, i);   /* (a repeat looks at what comes before it: i falls every time) */
            if (i < 0) return false;
            const Seg &s = segs[(size_t)i];
            double d = t - s.at;
            if (s.kind == REPEAT) { t = s.at - s.k[0] + fmod(d, s.k[0]); continue; }
            if (s.kind == CUBIC) v = s.k[0] + d * (s.k[1] + d * (s.k[2] + d * s.k[3]));
            else if (s.kind == SINUS) v = s.k[0] + s.k[1] * sin(2 * M_PI * fmod(s.k[2] * d, 1.0) + s.k[3] * M_PI / 180);
            else v = s.k[0];
            break;
        }
        *out = (float)fmax(-1e9, fmin(1e9, v));   /* (a cubic without an end grows without one) */
        return true;
    }
    /* from t on the value stays until then (seconds; t itself: it is moving, INFINITY: for good) */
    double moves(double t) const
    {
        int i = find(t, (int)segs.size());
        if (i >= 0) {
            const Seg &s = segs[(size_t)i];
            if (s.kind == REPEAT || (s.kind == CUBIC && (s.k[1] != 0 || s.k[2] != 0 || s.k[3] != 0)) || (s.kind == SINUS && s.k[1] != 0 && s.k[2] != 0)) return t;
        }
        return (size_t)(i + 1) < segs.size() ? segs[(size_t)(i + 1)].at : INFINITY;
    }
};

/* a property: a number, or (with a curve) that number until the curve's first segment takes over; times in QPC units (100 ns) */
struct Val {
    float v = 0;
    std::shared_ptr<const Curve> c;
    int64_t begin = not_begun;   /* of c: set by the first Commit that shows it */

    double since(int64_t t) const { return ((double)t - (double)begin) * 1e-7; }   /* (begin may be any number the program gave) */
    void start(int64_t now) { if (c && begin == not_begun) begin = c->begin != not_begun ? c->begin : now; }
    float at(int64_t t) const
    {
        float r = v;
        if (c && begin != not_begun && t >= begin) c->value(since(t), &r);
        return r;
    }
    /* when it changes next, from t on (t: it is moving), never: not any more */
    int64_t moves(int64_t t) const
    {
        if (!c || begin == not_begun) return never;
        if (t < begin) return begin;
        double s = since(t), n = c->moves(s);
        return n == s ? t : n < 1e11 ? std::max(t, begin + (int64_t)ceil(n * 1e7)) : never;
    }
    /* replaced by a number, or by a curve that starts from where it is now */
    void set(float f) { v = f; c.reset(); begin = not_begun; }
    void set(std::shared_ptr<const Curve> n, int64_t now)
    {
        if (c && c->begin == not_begun) now = std::max(now, begin);   /* it began with the frame shown now, which the clock may not have reached */
        v = at(now); c = std::move(n); begin = not_begun;
    }
};
} // namespace tt_dcomp
