/*
 * A stable merge sort for application comparators (DPA_Sort, LVM_SORTITEMS(EX), LVM_SORTGROUPS,
 * TVM_SORTCHILDRENCB). std::stable_sort's insertion step relies on a consistent comparator and can
 * walk off the array when a stateful or random callback answers differently for the same pair; this
 * one only ever indexes inside the array, whatever the comparator returns.
 */
#pragma once
#include <stddef.h>
#include <new>
#include "util/unwind_undo.h"

namespace tt {
/* sorts a[0..n) by less(x, y) (a strict "x before y"); ties keep their order. False: no memory, a unchanged. */
template <class T, class Less> bool merge_sort(T *a, size_t n, Less less)
{
    if (n < 2) return true;
    T *tmp = new (std::nothrow) T[n];
    if (!tmp) return false;
    struct DelGuard { T *p; ~DelGuard() { delete[] p; } } guard{ tmp };
    UnwindUndo undo(tmp, [](void *p) { delete[] (T *)p; }, true);
    T *src = a, *dst = tmp;
    for (size_t w = 1; w < n; w *= 2) {
        for (size_t lo = 0; lo < n; lo += 2 * w) {
            size_t mid = lo + w < n ? lo + w : n, hi = lo + 2 * w < n ? lo + 2 * w : n, i = lo, j = mid, k = lo;
            while (i < mid && j < hi) dst[k++] = less(src[j], src[i]) ? src[j++] : src[i++];
            while (i < mid) dst[k++] = src[i++];
            while (j < hi) dst[k++] = src[j++];
        }
        T *t = src; src = dst; dst = t;
    }
    if (src != a) for (size_t k = 0; k < n; k++) a[k] = src[k];
    return true;
}
}
