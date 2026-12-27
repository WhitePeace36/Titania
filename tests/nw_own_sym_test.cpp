/* Host unit test for src/util/own_symbols.h (compiled with -rdynamic and stripped of .symtab):
 * Verifies own_functions() resolves SHT_DYNSYM symbols when SHT_SYMTAB is absent,
 * prefers /proc/self/exe over a stale/mismatched tt_runtime_binary_path(), and
 * handles empty/zero inputs cleanly. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "util/own_symbols.h"

static const char *g_fake_bin = "/proc/self/exe";

const char *tt_runtime_binary_path(void)
{
    return g_fake_bin;
}

extern "C" __attribute__((noinline, used)) int nw_dynsym_probe_fn(int x)
{
    volatile int v = x * 3 + 7;
    return v;
}

int main(void)
{
    volatile int sink = nw_dynsym_probe_fn(5);
    (void)sink;

    uintptr_t pc = (uintptr_t)&nw_dynsym_probe_fn + 1;
    tt::own_function fn[2] = {};

    /* 1. Stripped binary (no SHT_SYMTAB): must resolve via SHT_DYNSYM */
    g_fake_bin = "/proc/self/exe";
    size_t got = tt::own_functions(&pc, 1, fn, 2);
    if (got != 1 || strcmp(fn[0].name, "nw_dynsym_probe_fn") != 0 || fn[0].count != 1) {
        fprintf(stderr, "FAIL: dynsym fallback got=%zu name='%s' count=%zu\n", got, fn[0].name, fn[0].count);
        return 1;
    }

    /* 2. Stale/replaced tt_runtime_binary_path(): must try /proc/self/exe first and still resolve */
    memset(fn, 0, sizeof fn);
    g_fake_bin = "/dev/null";
    got = tt::own_functions(&pc, 1, fn, 2);
    if (got != 1 || strcmp(fn[0].name, "nw_dynsym_probe_fn") != 0 || fn[0].count != 1) {
        fprintf(stderr, "FAIL: /proc/self/exe-first fallback got=%zu name='%s' count=%zu\n", got, fn[0].name, fn[0].count);
        return 1;
    }

    /* 3. Empty/zero inputs return 0 cleanly */
    if (tt::own_functions(nullptr, 0, fn, 1) != 0 || tt::own_functions(&pc, 1, fn, 0) != 0) {
        fprintf(stderr, "FAIL: empty input did not return 0\n");
        return 1;
    }

    printf("NW_OWN_SYM_TEST OK\n");
    return 0;
}
