/*
 * Host libraries the runtime uses but does not link: ICU, libxml2, fontconfig, freetype, pixman, libpng and zlib load
 * with dlopen(RTLD_LOCAL) on first use (ST2-3: avoids opening 10+ host libraries and their relocations on every start).
 *
 * Why: a library linked into the runtime, and everything it needs, is in the process's global symbol scope, and ICU
 * and libxml2 need libstdc++.so. EOS Easy Anti-Cheat's Linux module (loaded into the game, docs/ANTICHEAT.md) carries its own
 * static libstdc++ and exports its __once_proxy; ELF symbol lookup tries the global scope first, so its std::call_once
 * ran the host libstdc++'s __once_proxy, which reads the host copy's (empty) __once_call: a call to address 0 in the
 * game's first dlopen after the module was loaded (BattleBit Remastered, at DXVK's Vulkan start). Wine's wine64 has no
 * libstdc++ in its global scope, and neither has Titania now: the runtime links libstdc++ statically (its symbols stay
 * unexported, src/unixlib.dynlist), and nothing it loads with RTLD_GLOBAL needs libstdc++ (ntdll.so needs nothing).
 *
 * gen/gen_hostlibs.py makes a stub for every symbol the runtime uses from these libraries: "jmp *slot", one pointer
 * load per call. A slot starts at a resolver entry for its symbol (below), which loads the symbol's library once
 * (under a lock), looks the symbol up, fills its slot and goes on to it.
 *
 * ST2-6: if a library cannot be opened on first use (i386 VA exhaustion for ICU's 35 MB data, EMFILE with no free FD,
 * or missing library/symbol), NEVER abort or _exit(127) the guest process. Leave the slot unresolved so transient
 * resource exhaustion recovers automatically once FDs/VA are freed, log once per library, and tail-jump to an
 * ABI-matched fallback stub that returns that library's documented failure result cleanly.
 *
 * Titania's own copy (packaging/corelibs.sh, lib/<arch>/<soname>: the build it was compiled and tested against, RUNPATH
 * $ORIGIN) comes first; the host's library of the same soname only when there is none.
 */
#include "titania.h"
#include "util/keep_errno.h"
#include <dlfcn.h>
#include <pixman.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <type_traits>
#include <unistd.h>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#define ICU_HEADERS
#include "icu_exports.inc"
#undef ICU_HEADERS
#include <unicode/ucnv_err.h>

extern "C" {
struct tt_hostlib_sym { const char *name; void *data; long lib, size; };
extern void *tt_hostlib_slots[];
extern const tt_hostlib_sym tt_hostlib_syms[];
extern const int tt_hostlib_nsyms;
extern const char *const tt_hostlib_sonames[];
extern const int tt_hostlib_nlibs;
__attribute__((visibility("hidden"), used)) void *tt_hostlib_resolve(long i);
__attribute__((visibility("hidden"), used)) void tt_hostlib_noop(void *) {}
}
void *tt_bundled_dlopen(const char *soname, int flags);   /* proton.cpp */

namespace {
pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
void *handles[16];   /* per library, once loaded (gen_hostlibs.py: ICU, libxml2, fontconfig, freetype, pixman, png, zlib) */
bool logged_fail[16];

/* Generic ABI-safe fallback stubs (only reached on cold hostlib open/symbol failure). */
uintptr_t fail_zero(void) { return 0; }
uintptr_t fail_one(void) { return 1; }
intptr_t fail_neg1(void) { return -1; }
intptr_t fail_neg4(void) { return -4; }   /* Z_MEM_ERROR */
double fail_double_zero(void) { return 0.0; }
double fail_icu_no_num(void) { return U_NO_NUMERIC_VALUE; }
uint32_t fail_pass_u32(uint32_t c) { return c; }
void fail_u_getVersion(uint8_t *v) { if (v) memset(v, 0, 4); }
void fail_ucol_getVersion(const void *, uint8_t *v) { if (v) memset(v, 0, 4); }
uintptr_t fail_ft_first_char(void *, uint32_t *agindex) { if (agindex) *agindex = 0; return 0; }
uintptr_t fail_ft_next_char(void *, uintptr_t, uint32_t *agindex) { if (agindex) *agindex = 0; return 0; }

const pixman_box32_t empty_pixman_box = { 0, 0, 0, 0 };
const pixman_box32_t *fail_pixman_extents(void *) { return &empty_pixman_box; }
const pixman_box32_t *fail_pixman_rects(void *, int *n) { if (n) *n = 0; return &empty_pixman_box; }
/* Return 0 (FALSE) for pixman_region32_init_rects (pixman_bool_t); void init/clear/fini callers ignore eax/rax. */
uintptr_t fail_pixman_init(void *r) { if (r) memset(r, 0, sizeof(pixman_region32_t)); return 0; }

/* Compile-time ABI-matched ICU fallback stubs: collapses identical-ABI parameter/return shapes into a handful
 * of tiny functions while preserving exact SysV x64/i386 calling conventions (doubles, 64-bit args, structs)
 * and setting every UErrorCode * parameter to U_MEMORY_ALLOCATION_ERROR. */
template <class T> struct NormArg {
    using type = std::conditional_t<
        std::is_same_v<T, UErrorCode *>, UErrorCode *,
        std::conditional_t<(std::is_floating_point_v<T> || !std::is_scalar_v<T> || (sizeof(T) > sizeof(uintptr_t))),
                           T, uintptr_t>>;
};
template <class R> struct NormRet {
    using type = std::conditional_t<
        (std::is_same_v<R, const char *> || std::is_floating_point_v<R> ||
         !std::is_scalar_v<R> || (sizeof(R) > sizeof(uintptr_t))),
        R, uintptr_t>;
};
template <> struct NormRet<void> { using type = void; };

template <class... A>
void mark_uerrors(A... a)
{
    if constexpr (sizeof...(A) > 0) {
        auto mark = [](auto x) {
            if constexpr (std::is_same_v<decltype(x), UErrorCode *>) {
                if (x && U_SUCCESS(*x)) *x = U_MEMORY_ALLOCATION_ERROR;
            }
        };
        (mark(a), ...);
    }
}

template <class R, class... A>
R icu_fail_fn(A... a)
{
    mark_uerrors(a...);
    if constexpr (!std::is_void_v<R>) {
        if constexpr (std::is_same_v<R, const char *>) return "";
        else return R{};
    }
}

template <class... A>
intptr_t icu_fail_neg1_fn(A... a)
{
    mark_uerrors(a...);
    return -1;
}

template <class R>
constexpr bool ret_needs_custom()
{
    if constexpr (std::is_void_v<R>) return false;
    else return std::is_same_v<R, const char *> || std::is_floating_point_v<R> ||
                !std::is_scalar_v<R> || (sizeof(R) > sizeof(uintptr_t));
}

template <class F> struct IcuFailOf;
template <class R, class... A> struct IcuFailOf<R (*)(A...)> {
    static constexpr bool custom = (std::is_same_v<A, UErrorCode *> || ...) || ret_needs_custom<R>();
    static constexpr auto call = &icu_fail_fn<typename NormRet<R>::type, typename NormArg<A>::type...>;
};

template <class F> struct IcuFailNeg1Of;
template <class R, class... A> struct IcuFailNeg1Of<R (*)(A...)> {
    static constexpr auto call = &icu_fail_neg1_fn<typename NormArg<A>::type...>;
};

#define TT_HL_STR2(x) #x
#define TT_HL_STR(x) TT_HL_STR2(x)

bool str_starts(const char *s, const char *p) { return strncmp(s, p, strlen(p)) == 0; }

/* Cold-only lookup (zero static constructors, zero .data.rel.ro startup relocations). */
__attribute__((noinline, cold)) void *icu_fallback(const char *name)
{
    /* Special sentinels & pass-throughs checked before generic zero/UErrorCode fallback. */
    if (!strcmp(name, TT_HL_STR(ubrk_next)) || !strcmp(name, TT_HL_STR(ubrk_first)) ||
        !strcmp(name, TT_HL_STR(ubrk_last)) || !strcmp(name, TT_HL_STR(ubrk_previous)) ||
        !strcmp(name, TT_HL_STR(ubrk_following)) || !strcmp(name, TT_HL_STR(ubrk_preceding)) ||
        !strcmp(name, TT_HL_STR(ubrk_current)) || !strcmp(name, TT_HL_STR(u_getPropertyValueEnum)) ||
        !strcmp(name, TT_HL_STR(u_getPropertyEnum)))
        return (void *)fail_neg1;
    if (!strcmp(name, TT_HL_STR(usearch_first)))     return (void *)IcuFailNeg1Of<decltype(&usearch_first)>::call;
    if (!strcmp(name, TT_HL_STR(usearch_last)))      return (void *)IcuFailNeg1Of<decltype(&usearch_last)>::call;
    if (!strcmp(name, TT_HL_STR(usearch_next)))      return (void *)IcuFailNeg1Of<decltype(&usearch_next)>::call;
    if (!strcmp(name, TT_HL_STR(usearch_previous)))  return (void *)IcuFailNeg1Of<decltype(&usearch_previous)>::call;
    if (!strcmp(name, TT_HL_STR(usearch_following))) return (void *)IcuFailNeg1Of<decltype(&usearch_following)>::call;
    if (!strcmp(name, TT_HL_STR(usearch_preceding))) return (void *)IcuFailNeg1Of<decltype(&usearch_preceding)>::call;
    if (!strcmp(name, TT_HL_STR(u_getNumericValue))) return (void *)fail_icu_no_num;
    if (!strcmp(name, TT_HL_STR(u_tolower)) || !strcmp(name, TT_HL_STR(u_toupper)) ||
        !strcmp(name, TT_HL_STR(u_totitle)) || !strcmp(name, TT_HL_STR(u_charMirror)) ||
        !strcmp(name, TT_HL_STR(u_foldCase)))
        return (void *)fail_pass_u32;
    if (!strcmp(name, TT_HL_STR(u_getVersion))) return (void *)fail_u_getVersion;
    if (!strcmp(name, TT_HL_STR(ucol_getVersion)) || !strcmp(name, TT_HL_STR(ucol_getUCAVersion)))
        return (void *)fail_ucol_getVersion;

    /* 11 ICU symbols wired directly in src/icu.cpp (absent from src/icu_exports.inc). */
#define TT_ICU_EXTRA(f) if (!strcmp(name, TT_HL_STR(f))) return (void *)IcuFailOf<decltype(&f)>::call;
    TT_ICU_EXTRA(ubrk_safeClone)
    TT_ICU_EXTRA(ucnv_safeClone)
    TT_ICU_EXTRA(ucol_safeClone)
    TT_ICU_EXTRA(UCNV_FROM_U_CALLBACK_ESCAPE)
    TT_ICU_EXTRA(UCNV_FROM_U_CALLBACK_SKIP)
    TT_ICU_EXTRA(UCNV_FROM_U_CALLBACK_STOP)
    TT_ICU_EXTRA(UCNV_FROM_U_CALLBACK_SUBSTITUTE)
    TT_ICU_EXTRA(UCNV_TO_U_CALLBACK_ESCAPE)
    TT_ICU_EXTRA(UCNV_TO_U_CALLBACK_SKIP)
    TT_ICU_EXTRA(UCNV_TO_U_CALLBACK_STOP)
    TT_ICU_EXTRA(UCNV_TO_U_CALLBACK_SUBSTITUTE)
#undef TT_ICU_EXTRA

#define ICU_FN(f) \
    if constexpr (IcuFailOf<decltype(&f)>::custom) { \
        if (!strcmp(name, TT_HL_STR(f))) return (void *)IcuFailOf<decltype(&f)>::call; \
    }
#include "icu_exports.inc"
#undef ICU_FN
    return (void *)fail_zero;
}

__attribute__((noinline, cold)) void *fallback_for(long li, const char *name)
{
    const char *so = (li >= 0 && li < tt_hostlib_nlibs) ? tt_hostlib_sonames[li] : "";
    if (strstr(so, "libicu")) return icu_fallback(name);
    if (strstr(so, "libfreetype")) {
        if (!strcmp(name, "FT_Get_First_Char")) return (void *)fail_ft_first_char;
        if (!strcmp(name, "FT_Get_Next_Char"))  return (void *)fail_ft_next_char;
        if (!strcmp(name, "FT_Get_Gasp") || !strcmp(name, "FT_Get_CMap_Format"))
            return (void *)fail_neg1;
        if (!strcmp(name, "FT_Get_Font_Format") || !strcmp(name, "FT_Get_Postscript_Name") ||
            !strcmp(name, "FT_Get_Sfnt_Table") || !strcmp(name, "FT_Get_Char_Index") ||
            !strcmp(name, "FT_Get_Sfnt_Name_Count") || !strcmp(name, "FT_Get_Color_Glyph_Layer") ||
            !strcmp(name, "FT_MulDiv"))
            return (void *)fail_zero;
        return (void *)fail_one;   /* FT_Err_Cannot_Open_Resource (non-zero = error) */
    }
    if (strstr(so, "libfontconfig")) {
        if (str_starts(name, "FcPatternGet")) return (void *)fail_one;   /* FcResultNoMatch */
        if (!strcmp(name, "FcWeightFromOpenTypeDouble") || !strcmp(name, "FcWeightToOpenTypeDouble"))
            return (void *)fail_double_zero;
        return (void *)fail_zero;
    }
    if (strstr(so, "libpixman")) {
        if (!strcmp(name, "pixman_region32_extents")) return (void *)fail_pixman_extents;
        if (!strcmp(name, "pixman_region32_rectangles")) return (void *)fail_pixman_rects;
        if (str_starts(name, "pixman_region32_init") || !strcmp(name, "pixman_region32_clear") ||
            !strcmp(name, "pixman_region32_fini"))
            return (void *)fail_pixman_init;
        return (void *)fail_zero;
    }
    if (strstr(so, "libz")) {
        if (!strcmp(name, "compressBound") || !strcmp(name, "deflateBound") ||
            !strcmp(name, "crc32") || !strcmp(name, "adler32"))
            return (void *)fail_zero;
        return (void *)fail_neg4;   /* Z_MEM_ERROR */
    }
    if (strstr(so, "libxml2")) {
        if (!strcmp(name, "xmlXPathPopNumber")) return (void *)fail_double_zero;
        if (!strcmp(name, "xmlValidateName") || !strcmp(name, "xmlParseChunk") ||
            !strcmp(name, "xmlCtxtSetOptions") || !strcmp(name, "xmlCtxtUseOptions") ||
            !strcmp(name, "xmlC14NDocDumpMemory") || !strcmp(name, "xmlC14NExecute") ||
            !strcmp(name, "xmlNodeDump") || !strcmp(name, "xmlSaveDoc") ||
            !strcmp(name, "xmlSaveClose") || !strcmp(name, "xmlSchemaValidateDoc") ||
            !strcmp(name, "xmlSchemaValidateOneElement") || !strcmp(name, "xmlOutputBufferClose") ||
            !strcmp(name, "xmlOutputBufferFlush") || !strcmp(name, "xmlOutputBufferWriteString") ||
            !strcmp(name, "xmlDOMWrapAdoptNode") || !strcmp(name, "xmlCharEncCloseFunc") ||
            !strcmp(name, "htmlSetMetaEncoding") || !strcmp(name, "xmlXPathRegisterFunc") ||
            !strcmp(name, "xmlXPathRegisterNs") || !strcmp(name, "xmlXPathValuePush") ||
            !strcmp(name, "xmlXPathNodeSetAdd") || !strcmp(name, "xmlRemoveID") ||
            !strcmp(name, "xmlRemoveProp") || !strcmp(name, "xmlDictReference"))
            return (void *)fail_neg1;
        if (!strcmp(name, "xmlStrcmp") || !strcmp(name, "xmlStrcasecmp"))
            return (void *)fail_one;
        return (void *)fail_zero;
    }
    /* libpng and any other library: NULL / 0 indicates failure */
    return (void *)fail_zero;
}

/* Cold test-only fault injection (TITANIA_TEST_HOOKS=1): zero cost when unset or once loaded. */
__attribute__((noinline, cold)) bool test_fail_lib(long li, const char *so)
{
    const char *hooks = getenv("TITANIA_TEST_HOOKS");
    if (!hooks || strcmp(hooks, "1") != 0) return false;
    auto match = [&](const char *spec) -> bool {
        if (!spec || !*spec) return false;
        if (!strcmp(spec, "all")) return true;
        const char *p = spec;
        while (*p) {
            const char *c = strchr(p, ',');
            size_t len = c ? (size_t)(c - p) : strlen(p);
            if (len > 0) {
                for (const char *s = so; *s; s++)
                    if (!strncmp(s, p, len)) return true;
            }
            if (!c) break;
            p = c + 1;
        }
        return false;
    };
    if (match(getenv("TITANIA_TEST_HOSTLIB_FAIL"))) return true;
    static bool failed_once[16];   /* accessed only under lock in library() */
    if (li >= 0 && li < 16 && !failed_once[li] && match(getenv("TITANIA_TEST_HOSTLIB_FAIL_ONCE"))) {
        failed_once[li] = true;
        return true;
    }
    return false;
}

__attribute__((noinline, cold)) void log_load_failure(long li, const char *what, const char *why, const char *sym)
{
    if (li >= 0 && li < (long)(sizeof logged_fail / sizeof *logged_fail)) {
        if (__atomic_exchange_n(&logged_fail[li], true, __ATOMIC_RELAXED)) return;
    }
    tt_log("hostlibs: cannot load %s (%s), needed for %s; falling back gracefully\n",
           what, why ? why : "?", sym);
}

void *library(long li, const char *sym)
{
    if (li < 0 || li >= tt_hostlib_nlibs || li >= (long)(sizeof handles / sizeof *handles)) {
        log_load_failure(-1, "a host library", "bad index", sym);
        return nullptr;
    }
    void *h = __atomic_load_n(&handles[li], __ATOMIC_ACQUIRE);
    if (h) return h;
    tt::ScopedLock lk(lock);
    if (!(h = handles[li])) {
        const char *so = tt_hostlib_sonames[li];
        if (test_fail_lib(li, so)) {
            log_load_failure(li, so, "injected test failure", sym);
            return nullptr;
        }
        /* the program may have used up its descriptors: the 16 that process.cpp main keeps back, for as long as this takes. Only here, under
         * the lock, is the limit changed after the start */
        struct rlimit was, all;
        const bool more = !getrlimit(RLIMIT_NOFILE, &was) && was.rlim_cur < was.rlim_max;
        if (more) { all = was; all.rlim_cur = was.rlim_max; setrlimit(RLIMIT_NOFILE, &all); }
        h = tt_bundled_dlopen(so, RTLD_LAZY | RTLD_LOCAL);   /* lazy, as a linked library binds */
        if (more) setrlimit(RLIMIT_NOFILE, &was);
        if (!h) {
            log_load_failure(li, so, dlerror(), sym);
            return nullptr;
        }
        /* its variables (xmlFree): their values now, before any of its functions runs */
        for (int j = 0; j < tt_hostlib_nsyms; j++) {
            const tt_hostlib_sym &t = tt_hostlib_syms[j];
            if (t.lib != li || !t.size) continue;
            void *p = dlsym(h, t.name);
            if (!p) {
                log_load_failure(li, so, "data symbol missing", t.name);
                dlclose(h);
                return nullptr;
            }
            if ((size_t)t.size == sizeof(void *)) {
                void *val = nullptr;
                memcpy(&val, p, sizeof val);
                __atomic_store_n((void **)t.data, val, __ATOMIC_RELEASE);
            } else {
                memcpy(t.data, p, (size_t)t.size);
            }
        }
        /* libxml2 < 2.12 has lazy unlocked global init: run xmlInitParser once under lock before publishing handles[li] */
        if (strstr(so, "libxml2")) {
            void (*init_fn)(void) = (void (*)(void))dlsym(h, "xmlInitParser");
            if (init_fn) init_fn();
        }
        __atomic_store_n(&handles[li], h, __ATOMIC_RELEASE);
    }
    return h;
}
} // namespace

/* the symbol's first call: its library (once), then the symbol alone, as lazy binding does it (resolving all of a
 * library's symbols at once made every start that uses ICU 5 ms slower). Racing first calls store the same value. */
void *tt_hostlib_resolve(long i)
{
    tt::KeepErrno keep_errno;
    if (i < 0 || i >= tt_hostlib_nsyms) return (void *)fail_zero;
    const tt_hostlib_sym &s = tt_hostlib_syms[i];
    void *h = library(s.lib, s.name);
    if (!h) return fallback_for(s.lib, s.name);
    void *p = dlsym(h, s.name);
    if (!p) {
        log_load_failure(s.lib, tt_hostlib_sonames[s.lib], "symbol missing", s.name);
        return fallback_for(s.lib, s.name);
    }
    __atomic_store_n(&tt_hostlib_slots[i], p, __ATOMIC_RELEASE);
    return p;
}

/* The resolver entry's common part: the symbol's index is on the stack above the caller's return address. Every
 * argument register is kept (SysV: rdi rsi rdx rcx r8 r9, al for varargs, xmm0-7; i386: the stack, and ecx/edx
 * for safety), then the call goes on to the symbol as if it had been called directly. */
#if defined(__x86_64__)
asm(".text\n.globl tt_hostlib_entry\n.hidden tt_hostlib_entry\n.type tt_hostlib_entry,@function\n.p2align 4\n"
    "tt_hostlib_entry:\n"
    "    .cfi_startproc\n"
    "    .cfi_def_cfa_offset 16\n"
    "    pushq %rbp\n    .cfi_def_cfa_offset 24\n    .cfi_offset %rbp, -24\n"
    "    movq %rsp, %rbp\n    .cfi_def_cfa_register %rbp\n    andq $-16, %rsp\n    subq $192, %rsp\n"
    "    movq %rdi, 0(%rsp)\n    movq %rsi, 8(%rsp)\n    movq %rdx, 16(%rsp)\n    movq %rcx, 24(%rsp)\n"
    "    movq %r8, 32(%rsp)\n    movq %r9, 40(%rsp)\n    movq %rax, 48(%rsp)\n    movq %r10, 56(%rsp)\n"
    "    movdqa %xmm0, 64(%rsp)\n    movdqa %xmm1, 80(%rsp)\n    movdqa %xmm2, 96(%rsp)\n    movdqa %xmm3, 112(%rsp)\n"
    "    movdqa %xmm4, 128(%rsp)\n    movdqa %xmm5, 144(%rsp)\n    movdqa %xmm6, 160(%rsp)\n    movdqa %xmm7, 176(%rsp)\n"
    "    movq 8(%rbp), %rdi\n    call tt_hostlib_resolve\n    movq %rax, %r11\n"
    "    movq 0(%rsp), %rdi\n    movq 8(%rsp), %rsi\n    movq 16(%rsp), %rdx\n    movq 24(%rsp), %rcx\n"
    "    movq 32(%rsp), %r8\n    movq 40(%rsp), %r9\n    movq 48(%rsp), %rax\n    movq 56(%rsp), %r10\n"
    "    movdqa 64(%rsp), %xmm0\n    movdqa 80(%rsp), %xmm1\n    movdqa 96(%rsp), %xmm2\n    movdqa 112(%rsp), %xmm3\n"
    "    movdqa 128(%rsp), %xmm4\n    movdqa 144(%rsp), %xmm5\n    movdqa 160(%rsp), %xmm6\n    movdqa 176(%rsp), %xmm7\n"
    "    movq %rbp, %rsp\n    popq %rbp\n    .cfi_def_cfa %rsp, 16\n    addq $8, %rsp\n    .cfi_def_cfa_offset 8\n    jmp *%r11\n"
    "    .cfi_endproc\n"
    ".size tt_hostlib_entry,.-tt_hostlib_entry\n");
#else
asm(".text\n.globl tt_hostlib_entry\n.hidden tt_hostlib_entry\n.type tt_hostlib_entry,@function\n.p2align 4\n"
    "tt_hostlib_entry:\n"
    "    .cfi_startproc\n"
    "    .cfi_def_cfa_offset 8\n"
    "    pushl %ebp\n    .cfi_def_cfa_offset 12\n    .cfi_offset %ebp, -12\n"
    "    movl %esp, %ebp\n    .cfi_def_cfa_register %ebp\n    pushl %ecx\n    pushl %edx\n"
    "    andl $-16, %esp\n    subl $12, %esp\n    pushl 4(%ebp)\n    call tt_hostlib_resolve\n"
    "    movl -4(%ebp), %ecx\n    movl -8(%ebp), %edx\n"
    "    movl %ebp, %esp\n    popl %ebp\n    .cfi_def_cfa %esp, 8\n    addl $4, %esp\n    .cfi_def_cfa_offset 4\n    jmp *%eax\n"
    "    .cfi_endproc\n"
    ".size tt_hostlib_entry,.-tt_hostlib_entry\n");
#endif
