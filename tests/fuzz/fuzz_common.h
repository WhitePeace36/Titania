/* Shared by the parser harnesses (tests/fuzz/*_fuzz.cpp): the stub runtime in fuzz_stubs.cpp. */
#pragma once
#include "titania.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <vector>

void fuzz_init(void);                                       /* the fake TEB; call from LLVMFuzzerInitialize */
void *fuzz_lookup_hook(const char *dll, const char *fn);    /* a harness's extra builtins (weak: none) */

/* consumes input from the front: selector bytes, then the rest */
struct fuzz_input {
    const uint8_t *p;
    size_t n;
    uint8_t byte() { if (!n) return 0; n--; return *p++; }
    uint32_t u32() { uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)byte() << (i * 8); return v; }
};

/* a harness that #includes a source with FUZZ_NO_EXPORTS defined drops its TT_EXPORTS tables (and with
 * FUZZ_NO_COM its COM class registrations), so the linker's --gc-sections keeps only what the harness
 * reaches: an export table references every export */
#ifdef FUZZ_NO_EXPORTS
#undef TT_EXPORTS
#define TT_EXPORTS(...)
#endif
#ifdef FUZZ_NO_COM
#include "com.h"
#undef TT_COM_CLASS
#define TT_COM_CLASS(...)
#endif
