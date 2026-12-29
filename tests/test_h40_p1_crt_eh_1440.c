/*
 * Hunt-40 P1 CRT/EH regression test (dual-arch x64 + i386):
 *   H40-CAP-03 (P1): i386/x64 tt_crt_o_call cold first-use-of-errno path preserves SSE2/x87/register args
 *                    and maintains plain vs _o_ errno isolation on brand-new threads.
 *   H40-CAP-05 (P1): call_se_translator validates eh_tls.se_translator via tt_code_callable() on both
 *                    i386 (src/msvcrt_eh32.cpp) and x64 (src/cxx_eh64.cpp), plus direct sibling EH
 *                    guest callback guards (__DestructExceptionObject, __CxxExceptionFilter, _except_handler3).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int checks = 0;
static int fails = 0;

#define CHECK(cond) do { \
    checks++; \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, #cond); \
        fails++; \
    } \
} while (0)

/* =========================================================================
 * Part 1: H40-CAP-03 (src/crt_o.cpp) — fresh-thread first _o_ call ABI safety
 * ========================================================================= */

typedef int *(__cdecl *pfn_errno_t)(void);
typedef double (__cdecl *pfn_pow_t)(double, double);
typedef double (__cdecl *pfn_acos_t)(double);
typedef int (__cdecl *pfn_fcvt_s_t)(char *, size_t, double, int, int *, int *);

static HMODULE g_ucrt;

struct o_thread_res {
    int ok;
    double pow_val;
    int fcvt_rc, dec, sgn;
    char fcvt_buf[32];
    int err_plain, err_o;
};

#ifndef _WIN64
struct dbl2_box { double x, y, r; };

static double call_ci_binary(void *fn, double x, double y)
{
    struct dbl2_box d = { x, y, 0.0 };
    __asm__ volatile(
        "fldl 0(%0)\n\t"
        "fldl 8(%0)\n\t"
        "call *%1\n\t"
        "fstpl 16(%0)\n\t"
        :
        : "S"(&d), "D"(fn)
        : "eax", "ecx", "edx", "st", "st(1)", "memory", "cc"
    );
    return d.r;
}

static __attribute__((noinline, target("sse2"))) double call_sse2_binary(void *fn, double x, double y)
{
    struct dbl2_box d = { x, y, 0.0 };
    __asm__ volatile(
        "movsd 0(%0), %%xmm0\n\t"
        "movsd 8(%0), %%xmm1\n\t"
        "call *%1\n\t"
        "movsd %%xmm0, 16(%0)\n\t"
        :
        : "S"(&d), "D"(fn)
        : "eax", "ecx", "edx", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "memory", "cc"
    );
    return d.r;
}

/* First _o_ call on a brand-new i386 thread: _o__CIpow goes through tt_crt_o_call cold path */
static DWORD WINAPI i386_fresh_ci_thread(void *arg)
{
    struct o_thread_res *r = (struct o_thread_res *)arg;
    void *o_cipow = (void *)GetProcAddress(g_ucrt, "_o__CIpow");
    pfn_errno_t plain_errno = (pfn_errno_t)(void *)GetProcAddress(g_ucrt, "_errno");
    pfn_errno_t o_errno = (pfn_errno_t)(void *)GetProcAddress(g_ucrt, "_o__errno");
    if (!o_cipow || !plain_errno || !o_errno) return 1;
    r->pow_val = call_ci_binary(o_cipow, 2.0, 10.0);
    r->err_plain = *plain_errno();
    r->err_o = *o_errno();
    r->ok = (fabs(r->pow_val - 1024.0) < 1e-9 && r->err_plain == 0 && r->err_o == 0);
    return 0;
}

/* First _o_ call on a brand-new i386 thread: _o__libm_sse2_pow_precise / _o___libm_sse2_pow */
static DWORD WINAPI i386_fresh_sse2_thread(void *arg)
{
    struct o_thread_res *r = (struct o_thread_res *)arg;
    void *o_sse = (void *)GetProcAddress(g_ucrt, "_o__libm_sse2_pow_precise");
    void *o_sse2 = (void *)GetProcAddress(g_ucrt, "_o___libm_sse2_pow");
    if (!o_sse || !o_sse2) return 1;
    double v1 = call_sse2_binary(o_sse, 3.0, 4.0);
    double v2 = call_sse2_binary(o_sse2, 2.0, 8.0);
    r->pow_val = v1 + v2;
    r->ok = (fabs(v1 - 81.0) < 1e-9 && fabs(v2 - 256.0) < 1e-9);
    return 0;
}
#endif

/* First _o_ call on a brand-new thread (both x64 and i386): _o_pow + _o_acos(2.0) EDOM isolation */
static DWORD WINAPI fresh_o_math_thread(void *arg)
{
    struct o_thread_res *r = (struct o_thread_res *)arg;
    pfn_pow_t o_pow = (pfn_pow_t)(void *)GetProcAddress(g_ucrt, "_o_pow");
    pfn_acos_t o_acos = (pfn_acos_t)(void *)GetProcAddress(g_ucrt, "_o_acos");
    pfn_fcvt_s_t o_fcvt = (pfn_fcvt_s_t)(void *)GetProcAddress(g_ucrt, "_o__fcvt_s");
    pfn_errno_t plain_errno = (pfn_errno_t)(void *)GetProcAddress(g_ucrt, "_errno");
    pfn_errno_t o_errno = (pfn_errno_t)(void *)GetProcAddress(g_ucrt, "_o__errno");
    if (!o_pow || !o_acos || !o_fcvt || !plain_errno || !o_errno) return 1;

    /* Very first _o_ call on this thread (tls_errno == NULL -> cold tt__errno() path) */
    r->pow_val = o_pow(2.0, 10.0);
    r->dec = 0; r->sgn = 0;
    r->fcvt_rc = o_fcvt(r->fcvt_buf, sizeof(r->fcvt_buf), 1.5, 3, &r->dec, &r->sgn);
    (void)o_acos(2.0); /* sets _o_ errno = EDOM (33), plain errno must stay 0 */
    r->err_plain = *plain_errno();
    r->err_o = *o_errno();
    r->ok = (fabs(r->pow_val - 1024.0) < 1e-9 &&
             r->fcvt_rc == 0 && strcmp(r->fcvt_buf, "1500") == 0 &&
             r->dec == 1 && r->sgn == 0 &&
             r->err_plain == 0 && r->err_o == 33);
    return 0;
}

static void test_h40_cap03_crt_o(void)
{
    g_ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(g_ucrt != NULL);
    if (!g_ucrt) return;

    struct o_thread_res r1;
    memset(&r1, 0, sizeof(r1));
    HANDLE th = CreateThread(NULL, 0, fresh_o_math_thread, &r1, 0, NULL);
    CHECK(th != NULL);
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        CloseHandle(th);
        CHECK(r1.ok);
    }

#ifndef _WIN64
    struct o_thread_res r2, r3;
    memset(&r2, 0, sizeof(r2));
    memset(&r3, 0, sizeof(r3));
    HANDLE th2 = CreateThread(NULL, 0, i386_fresh_ci_thread, &r2, 0, NULL);
    CHECK(th2 != NULL);
    if (th2) {
        CHECK(WaitForSingleObject(th2, 5000) == WAIT_OBJECT_0);
        CloseHandle(th2);
        CHECK(r2.ok);
    }
    HANDLE th3 = CreateThread(NULL, 0, i386_fresh_sse2_thread, &r3, 0, NULL);
    CHECK(th3 != NULL);
    if (th3) {
        CHECK(WaitForSingleObject(th3, 5000) == WAIT_OBJECT_0);
        CloseHandle(th3);
        CHECK(r3.ok);
    }
#endif
}

/* =========================================================================
 * Part 2: H40-CAP-05 (msvcrt_eh32.cpp / cxx_eh64.cpp) — call_se_translator
 *         & sibling guest EH callbacks tt_code_callable() validation
 * ========================================================================= */

typedef void (__cdecl *se_translator_t)(unsigned, EXCEPTION_POINTERS *);
typedef se_translator_t (__cdecl *pfn_set_se_translator_t)(se_translator_t);
typedef void (__cdecl *pfn_destruct_exc_t)(EXCEPTION_RECORD *);
typedef int (__cdecl *pfn_cxx_exc_filter_t)(EXCEPTION_POINTERS *, const void *, int, void **);

static volatile int g_trans_calls = 0;
static volatile unsigned g_trans_code = 0;
static void __cdecl valid_translator(unsigned code, EXCEPTION_POINTERS *ep)
{
    (void)ep;
    g_trans_calls++;
    g_trans_code = code;
}

static volatile int g_dtor_calls = 0;
static void *volatile g_dtor_obj = NULL;
#ifdef _WIN64
static void __cdecl valid_dtor(void *obj)
{
    g_dtor_calls++;
    g_dtor_obj = obj;
}
#else
static void __attribute__((thiscall)) valid_dtor(void *obj)
{
    g_dtor_calls++;
    g_dtor_obj = obj;
}
#endif

static volatile int g_winrt_release_calls = 0;
static volatile int g_copy_ctor_calls = 0;
#ifdef _WIN64
static void __cdecl valid_copy_ctor(void *dst, const void *src) { (void)dst; (void)src; g_copy_ctor_calls++; }
#else
static void __attribute__((thiscall)) valid_copy_ctor(void *dst, const void *src) { (void)dst; (void)src; g_copy_ctor_calls++; }
#endif
struct fake_unk {
    void **vtbl;
};
static ULONG WINAPI fake_qi(void *self, const void *riid, void **out) { (void)self; (void)riid; (void)out; return 0x80004002UL; }
static ULONG WINAPI fake_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI fake_release(void *self) { (void)self; g_winrt_release_calls++; return 0; }
static void *g_valid_vtbl[3] = { (void *)fake_qi, (void *)fake_addref, (void *)fake_release };

#ifdef _WIN64

/* x64 FH3 synthetic metadata placed inside our exe image so RVAs are in-module */
struct fh3_catchblock64 { UINT flags; UINT type_info; int offset; UINT handler; UINT frame; };
struct fh3_tryblock64 { int start_level, end_level, catch_level; UINT catchblock_count; UINT catchblock; };
struct fh3_descr64 {
    UINT magic, unwind_count, unwind_table, tryblock_count, tryblock;
    UINT ipmap_count, ipmap;
    int unwind_help;
    UINT expect_list, flags;
};
struct cxx_type_info64 { UINT flags; UINT type_info; int this_off, vbase_descr, vbase_off; UINT size; UINT copy_ctor; };
struct cxx_type_info_table64 { UINT count; UINT info[1]; };
struct cxx_exc_type64 { UINT flags; UINT destructor; UINT custom_handler; UINT type_info_table; };
struct type_info64 { const void *vtable; char *name; char mangled[16]; };

static struct fh3_tryblock64 g_tb64 = { 0, 0, 1, 0, 0 };
static struct fh3_catchblock64 g_cb64_bad;
static struct fh3_tryblock64 g_tb64_bad;
static struct fh3_descr64 g_descr64;
static struct type_info64 g_ti64 = { NULL, NULL, ".H" };
static struct cxx_type_info64 g_cti64;
static struct cxx_type_info_table64 g_ctit64;
static struct cxx_exc_type64 g_throw64;

typedef EXCEPTION_DISPOSITION (__cdecl *pfn_cxx_fh3_64_t)(EXCEPTION_RECORD *, ULONG64, CONTEXT *, DISPATCHER_CONTEXT *);

static EXCEPTION_DISPOSITION invoke_fh3_64(pfn_cxx_fh3_64_t fh3, DWORD code)
{
    ULONG64 base = (ULONG64)(uintptr_t)GetModuleHandleA(NULL);
    memset(&g_descr64, 0, sizeof(g_descr64));
    g_descr64.magic = 0x19930520u;
    g_descr64.tryblock_count = 1;
    g_descr64.tryblock = (UINT)((uintptr_t)&g_tb64 - (uintptr_t)base);
    g_descr64.ipmap_count = 0;
    g_descr64.unwind_help = 0;
    g_descr64.flags = 0;

    UINT descr_rva = (UINT)((uintptr_t)&g_descr64 - (uintptr_t)base);
    int frame_slots[4] = { -2, -1, 0, 0 };
    EXCEPTION_RECORD rec;
    CONTEXT ctx;
    DISPATCHER_CONTEXT dc;
    memset(&rec, 0, sizeof(rec));
    memset(&ctx, 0, sizeof(ctx));
    memset(&dc, 0, sizeof(dc));
    rec.ExceptionCode = code;
    dc.ControlPc = base;
    dc.ImageBase = base;
    dc.HandlerData = &descr_rva;
    return fh3(&rec, (ULONG64)(uintptr_t)frame_slots, &ctx, &dc);
}

#else

struct fh3_catchblock32 { UINT flags; const void *type_info; int offset; void *handler; };
struct fh3_tryblock32 { int start_level, end_level, catch_level; UINT catchblock_count; const void *catchblock; };
struct fh3_descr32 {
    UINT magic, unwind_count;
    const void *unwind_table;
    UINT tryblock_count;
    const struct fh3_tryblock32 *tryblock;
    UINT ipmap_count;
    const void *ipmap;
    const void *expect_list;
    UINT flags;
};
struct cxx_frame32 {
    void *next;
    void *handler;
    int trylevel;
    DWORD ebp;
};
struct cxx_type_info32 { UINT flags; const void *type_info; int this_off, vbase_descr, vbase_off; UINT size; void *copy_ctor; };
struct cxx_type_info_table32 { UINT count; const struct cxx_type_info32 *info[1]; };
struct cxx_exc_type32 { UINT flags; void *destructor; void *custom_handler; const struct cxx_type_info_table32 *type_info_table; };
struct type_info32 { const void *vtable; char *name; char mangled[16]; };

struct fh3_args32 { EXCEPTION_RECORD *rec; void *frame; CONTEXT *ctx; void *disp; void *fn; };

static DWORD call_cxx_fh3_32(void *fn, void *func_info, EXCEPTION_RECORD *rec, void *frame, CONTEXT *ctx, void *disp)
{
    struct fh3_args32 a = { rec, frame, ctx, disp, fn };
    DWORD ret;
    __asm__ volatile(
        "pushl 12(%1)\n\t"
        "pushl 8(%1)\n\t"
        "pushl 4(%1)\n\t"
        "pushl 0(%1)\n\t"
        "call *16(%1)\n\t"
        "addl $16, %%esp\n\t"
        : "=a"(ret)
        : "S"(&a), "a"(func_info)
        : "ecx", "edx", "memory", "cc"
    );
    return ret;
}

static DWORD invoke_fh3_32(void *fh3, DWORD code)
{
    struct fh3_tryblock32 tb = { 0, 0, 1, 0, NULL };
    struct fh3_descr32 d;
    memset(&d, 0, sizeof(d));
    d.magic = 0x19930520u;
    d.tryblock_count = 1;
    d.tryblock = &tb;

    struct cxx_frame32 f;
    memset(&f, 0, sizeof(f));
    f.trylevel = -1;

    EXCEPTION_RECORD rec;
    CONTEXT ctx;
    memset(&rec, 0, sizeof(rec));
    memset(&ctx, 0, sizeof(ctx));
    rec.ExceptionCode = code;
    return call_cxx_fh3_32(fh3, &d, &rec, &f, &ctx, NULL);
}

struct scope_entry32 { int prev; void *filter; void *handler; };
struct seh_frame32 {
    void *saved_esp;
    void *ep_slot;
    void *next;
    void *handler;
    const struct scope_entry32 *scopetable;
    int trylevel;
    DWORD ebp;
};
typedef DWORD (__cdecl *pfn_except_handler3_t)(EXCEPTION_RECORD *, void *, CONTEXT *, void *);

static DWORD invoke_eh3_filter_ret1(void) { return 1; }

#endif

static void test_h40_cap05_eh_callbacks(void)
{
    HMODULE ms = GetModuleHandleA("msvcrt.dll");
    CHECK(ms != NULL);
    if (!ms) return;

    pfn_set_se_translator_t set_trans = (pfn_set_se_translator_t)(void *)GetProcAddress(ms, "_set_se_translator");
    void *fh3_raw = (void *)GetProcAddress(ms, "__CxxFrameHandler3");
    pfn_destruct_exc_t destruct_exc = (pfn_destruct_exc_t)(void *)GetProcAddress(ms, "__DestructExceptionObject");
    pfn_cxx_exc_filter_t exc_filter = (pfn_cxx_exc_filter_t)(void *)GetProcAddress(ms, "__CxxExceptionFilter");
    CHECK(set_trans && fh3_raw && destruct_exc && exc_filter);
    if (!set_trans || !fh3_raw || !destruct_exc || !exc_filter) return;

    /* Allocate helper pages for non-exec, NOACCESS, PAGE_GUARD, and freed-JIT tests */
    BYTE *rw_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    BYTE *na_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    BYTE *gd_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    BYTE *jit_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(rw_page && na_page && gd_page && jit_page);
    if (!rw_page || !na_page || !gd_page || !jit_page) return;

    rw_page[0] = 0xC3; /* ret in non-exec RW page */
    gd_page[0] = 0xC3;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(gd_page, 4096, PAGE_EXECUTE_READ | PAGE_GUARD, &old_prot));

    /* Tiny executable stub: inc byte ptr [rip/imm] is tricky; simple 'ret' (0xC3) proves callable then freed */
    jit_page[0] = 0xC3;

    /* 1. Valid se_translator IS invoked */
    g_trans_calls = 0;
    g_trans_code = 0;
    se_translator_t prev = set_trans(valid_translator);
    CHECK(prev == NULL);
#ifdef _WIN64
    CHECK(invoke_fh3_64((pfn_cxx_fh3_64_t)fh3_raw, 0xE0001234u) == ExceptionContinueSearch);
#else
    CHECK(invoke_fh3_32(fh3_raw, 0xE0001234u) == 1 /* ExceptionContinueSearch */);
#endif
    CHECK(g_trans_calls == 1 && g_trans_code == 0xE0001234u);

    /* 2. Bogus unmapped pointer must NOT fault */
    set_trans((se_translator_t)(uintptr_t)0xDEAD0000u);
#ifdef _WIN64
    CHECK(invoke_fh3_64((pfn_cxx_fh3_64_t)fh3_raw, 0xE0001235u) == ExceptionContinueSearch);
#else
    CHECK(invoke_fh3_32(fh3_raw, 0xE0001235u) == 1);
#endif

    /* 3. Non-executable PAGE_READWRITE pointer must NOT fault */
    set_trans((se_translator_t)(void *)rw_page);
#ifdef _WIN64
    CHECK(invoke_fh3_64((pfn_cxx_fh3_64_t)fh3_raw, 0xE0001236u) == ExceptionContinueSearch);
#else
    CHECK(invoke_fh3_32(fh3_raw, 0xE0001236u) == 1);
#endif

    /* 4. PAGE_NOACCESS pointer must NOT fault */
    set_trans((se_translator_t)(void *)na_page);
#ifdef _WIN64
    CHECK(invoke_fh3_64((pfn_cxx_fh3_64_t)fh3_raw, 0xE0001237u) == ExceptionContinueSearch);
#else
    CHECK(invoke_fh3_32(fh3_raw, 0xE0001237u) == 1);
#endif

    /* 5. PAGE_GUARD executable pointer must NOT fault (tt_vm_code_executable rejects PAGE_GUARD) */
    set_trans((se_translator_t)(void *)gd_page);
#ifdef _WIN64
    CHECK(invoke_fh3_64((pfn_cxx_fh3_64_t)fh3_raw, 0xE0001238u) == ExceptionContinueSearch);
#else
    CHECK(invoke_fh3_32(fh3_raw, 0xE0001238u) == 1);
#endif

    /* 6. Unloaded / VirtualFree'd translator stub must NOT fault */
    set_trans((se_translator_t)(void *)jit_page);
#ifdef _WIN64
    CHECK(invoke_fh3_64((pfn_cxx_fh3_64_t)fh3_raw, 0xE0001239u) == ExceptionContinueSearch);
#else
    CHECK(invoke_fh3_32(fh3_raw, 0xE0001239u) == 1);
#endif
    CHECK(VirtualFree(jit_page, 0, MEM_RELEASE));
    jit_page = NULL;
#ifdef _WIN64
    CHECK(invoke_fh3_64((pfn_cxx_fh3_64_t)fh3_raw, 0xE000123Au) == ExceptionContinueSearch);
#else
    CHECK(invoke_fh3_32(fh3_raw, 0xE000123Au) == 1);
#endif

    set_trans(NULL);

    /* 7. Sibling: __DestructExceptionObject valid vs bogus/unmapped/non-exec/WinRT */
    {
        int dummy_obj = 42;
        EXCEPTION_RECORD rec;
        memset(&rec, 0, sizeof(rec));
        rec.ExceptionCode = 0xE06D7363u;
        rec.ExceptionInformation[0] = 0x19930520u;
        rec.ExceptionInformation[1] = (ULONG_PTR)&dummy_obj;

#ifdef _WIN64
        ULONG64 base = (ULONG64)(uintptr_t)GetModuleHandleA(NULL);
        rec.NumberParameters = 4;
        rec.ExceptionInformation[2] = (ULONG_PTR)&g_throw64;
        rec.ExceptionInformation[3] = (ULONG_PTR)base;

        memset(&g_throw64, 0, sizeof(g_throw64));
        g_throw64.destructor = (UINT)((uintptr_t)valid_dtor - (uintptr_t)base);
        g_dtor_calls = 0; g_dtor_obj = NULL;
        destruct_exc(&rec);
        CHECK(g_dtor_calls == 1 && g_dtor_obj == &dummy_obj);

        /* Bogus unmapped RVA (base=0, destructor=0xDEAD0000) */
        rec.ExceptionInformation[3] = 0;
        g_throw64.destructor = 0xDEAD0000u;
        g_dtor_calls = 0;
        destruct_exc(&rec);
        CHECK(g_dtor_calls == 0);

        /* Unreadable ThrowInfo pointer */
        rec.ExceptionInformation[2] = (ULONG_PTR)na_page;
        destruct_exc(&rec);

        /* TYPE_FLAG_WINRT with valid vs bogus vtable/Release */
        rec.ExceptionInformation[2] = (ULONG_PTR)&g_throw64;
        memset(&g_throw64, 0, sizeof(g_throw64));
        g_throw64.flags = 16u; /* TYPE_FLAG_WINRT */
        struct fake_unk u_ok = { g_valid_vtbl };
        struct fake_unk *pu_ok = &u_ok;
        rec.ExceptionInformation[1] = (ULONG_PTR)&pu_ok;
        g_winrt_release_calls = 0;
        destruct_exc(&rec);
        CHECK(g_winrt_release_calls == 1);

        void *bad_vtbl[3] = { rw_page, rw_page, rw_page };
        struct fake_unk u_bad = { bad_vtbl };
        struct fake_unk *pu_bad = &u_bad;
        rec.ExceptionInformation[1] = (ULONG_PTR)&pu_bad;
        g_winrt_release_calls = 0;
        destruct_exc(&rec);
        CHECK(g_winrt_release_calls == 0);

        /* Bogus Release in NOACCESS */
        rec.ExceptionInformation[1] = (ULONG_PTR)na_page;
        destruct_exc(&rec);
#else
        struct cxx_exc_type32 throw32;
        memset(&throw32, 0, sizeof(throw32));
        rec.NumberParameters = 3;
        rec.ExceptionInformation[2] = (ULONG_PTR)&throw32;

        throw32.destructor = (void *)valid_dtor;
        g_dtor_calls = 0; g_dtor_obj = NULL;
        destruct_exc(&rec);
        CHECK(g_dtor_calls == 1 && g_dtor_obj == &dummy_obj);

        throw32.destructor = (void *)(uintptr_t)0xDEAD0000u;
        g_dtor_calls = 0;
        destruct_exc(&rec);
        CHECK(g_dtor_calls == 0);

        throw32.destructor = (void *)rw_page;
        destruct_exc(&rec);
        CHECK(g_dtor_calls == 0);

        rec.ExceptionInformation[2] = (ULONG_PTR)na_page;
        destruct_exc(&rec);

        rec.ExceptionInformation[2] = (ULONG_PTR)&throw32;
        memset(&throw32, 0, sizeof(throw32));
        throw32.flags = 16u; /* TYPE_FLAG_WINRT */
        struct fake_unk u_ok = { g_valid_vtbl };
        struct fake_unk *pu_ok = &u_ok;
        rec.ExceptionInformation[1] = (ULONG_PTR)&pu_ok;
        g_winrt_release_calls = 0;
        destruct_exc(&rec);
        CHECK(g_winrt_release_calls == 1);

        void *bad_vtbl[3] = { rw_page, rw_page, rw_page };
        struct fake_unk u_bad = { bad_vtbl };
        struct fake_unk *pu_bad = &u_bad;
        rec.ExceptionInformation[1] = (ULONG_PTR)&pu_bad;
        g_winrt_release_calls = 0;
        destruct_exc(&rec);
        CHECK(g_winrt_release_calls == 0);

        rec.ExceptionInformation[1] = (ULONG_PTR)na_page;
        destruct_exc(&rec);
#endif
    }

    /* 8. Sibling: __CxxExceptionFilter with bogus copy_ctor must NOT fault */
    {
        int src_obj = 123;
        void *dst_obj = NULL;
        EXCEPTION_RECORD rec;
        CONTEXT ctx;
        EXCEPTION_POINTERS ep = { &rec, &ctx };
        memset(&rec, 0, sizeof(rec));
        memset(&ctx, 0, sizeof(ctx));
        rec.ExceptionCode = 0xE06D7363u;
        rec.ExceptionInformation[0] = 0x19930520u;
        rec.ExceptionInformation[1] = (ULONG_PTR)&src_obj;

#ifdef _WIN64
        ULONG64 base = (ULONG64)(uintptr_t)GetModuleHandleA(NULL);
        memset(&g_cti64, 0, sizeof(g_cti64));
        g_cti64.type_info = (UINT)((uintptr_t)&g_ti64 - (uintptr_t)base);
        g_cti64.vbase_descr = -1;
        g_cti64.size = sizeof(int);
        g_cti64.copy_ctor = (UINT)((uintptr_t)&g_ti64 - (uintptr_t)base); /* points to non-exec .data */
        g_ctit64.count = 1;
        g_ctit64.info[0] = (UINT)((uintptr_t)&g_cti64 - (uintptr_t)base);
        memset(&g_throw64, 0, sizeof(g_throw64));
        g_throw64.type_info_table = (UINT)((uintptr_t)&g_ctit64 - (uintptr_t)base);

        rec.NumberParameters = 4;
        rec.ExceptionInformation[2] = (ULONG_PTR)&g_throw64;
        rec.ExceptionInformation[3] = (ULONG_PTR)base;
        CHECK(exc_filter(&ep, &g_ti64, 0, &dst_obj) == 1);

        /* Non-callable catch handler must skip BEFORE invoking copy_ctor */
        g_cti64.copy_ctor = (UINT)((uintptr_t)valid_copy_ctor - (uintptr_t)base);
        memset(&g_cb64_bad, 0, sizeof(g_cb64_bad));
        g_cb64_bad.type_info = (UINT)((uintptr_t)&g_ti64 - (uintptr_t)base);
        g_cb64_bad.offset = 8;
        g_cb64_bad.handler = (UINT)((uintptr_t)&g_ti64 - (uintptr_t)base); /* non-exec .data */
        g_tb64_bad.start_level = -1;
        g_tb64_bad.end_level = 0;
        g_tb64_bad.catch_level = 1;
        g_tb64_bad.catchblock_count = 1;
        g_tb64_bad.catchblock = (UINT)((uintptr_t)&g_cb64_bad - (uintptr_t)base);
        memset(&g_descr64, 0, sizeof(g_descr64));
        g_descr64.magic = 0x19930520u;
        g_descr64.tryblock_count = 1;
        g_descr64.tryblock = (UINT)((uintptr_t)&g_tb64_bad - (uintptr_t)base);
        UINT descr_rva = (UINT)((uintptr_t)&g_descr64 - (uintptr_t)base);
        int frame_slots[8] = { -2, -1, 0, 0, 0, 0, 0, 0 };
        DISPATCHER_CONTEXT dc;
        memset(&dc, 0, sizeof(dc));
        dc.ControlPc = base;
        dc.ImageBase = base;
        dc.HandlerData = &descr_rva;
        g_copy_ctor_calls = 0;
        CHECK(((pfn_cxx_fh3_64_t)fh3_raw)(&rec, (ULONG64)(uintptr_t)frame_slots, &ctx, &dc) == ExceptionContinueSearch);
        CHECK(g_copy_ctor_calls == 0);
#else
        struct type_info32 ti32 = { NULL, NULL, ".H" };
        struct cxx_type_info32 cti32;
        memset(&cti32, 0, sizeof(cti32));
        cti32.type_info = &ti32;
        cti32.vbase_descr = -1;
        cti32.size = sizeof(int);
        cti32.copy_ctor = (void *)rw_page; /* non-exec */
        struct cxx_type_info_table32 ctit32 = { 1, { &cti32 } };
        struct cxx_exc_type32 throw32 = { 0, NULL, NULL, &ctit32 };

        rec.NumberParameters = 3;
        rec.ExceptionInformation[2] = (ULONG_PTR)&throw32;
        CHECK(exc_filter(&ep, &ti32, 0, &dst_obj) == 1);

        /* Non-callable catch handler must skip BEFORE invoking copy_ctor */
        cti32.copy_ctor = (void *)valid_copy_ctor;
        struct fh3_catchblock32 cb32_bad = { 0, &ti32, 4, (void *)rw_page };
        struct fh3_tryblock32 tb32_bad = { -1, 0, 1, 1, &cb32_bad };
        struct fh3_descr32 d32_bad;
        memset(&d32_bad, 0, sizeof(d32_bad));
        d32_bad.magic = 0x19930520u;
        d32_bad.tryblock_count = 1;
        d32_bad.tryblock = &tb32_bad;
        struct { struct cxx_frame32 f; int slot[4]; } fr32;
        memset(&fr32, 0, sizeof(fr32));
        fr32.f.trylevel = -1;
        g_copy_ctor_calls = 0;
        CHECK(call_cxx_fh3_32(fh3_raw, &d32_bad, &rec, &fr32.f, &ctx, NULL) == 1);
        CHECK(g_copy_ctor_calls == 0);
#endif
    }

#ifndef _WIN64
    /* 9. i386 sibling: _except_handler3 with non-callable filter / non-callable handler */
    {
        pfn_except_handler3_t eh3 = (pfn_except_handler3_t)(void *)GetProcAddress(ms, "_except_handler3");
        CHECK(eh3 != NULL);
        if (eh3) {
            struct scope_entry32 tbl[2] = {
                { -1, (void *)rw_page, (void *)rw_page },
                { 0, (void *)invoke_eh3_filter_ret1, (void *)rw_page }
            };
            struct seh_frame32 sf;
            memset(&sf, 0, sizeof(sf));
            sf.scopetable = tbl;
            sf.trylevel = 1;
            EXCEPTION_RECORD rec;
            CONTEXT ctx;
            memset(&rec, 0, sizeof(rec));
            memset(&ctx, 0, sizeof(ctx));
            rec.ExceptionCode = 0xE0001240u;
            /* &sf.next is the seh_frame* (after saved_esp and ep_slot) */
            CHECK(eh3(&rec, &sf.next, &ctx, NULL) == 1 /* ExceptionContinueSearch */);
        }
    }
#endif

    VirtualFree(rw_page, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);
    VirtualFree(gd_page, 0, MEM_RELEASE);
}

int main(void)
{
    test_h40_cap03_crt_o();
    test_h40_cap05_eh_callbacks();
    printf("%d checks, %d failures\n", checks, fails);
    if (fails || checks < 10) return 1;
    printf("TEST_H40_P1_CRT_EH_1440 OK\n");
    return 0;
}
