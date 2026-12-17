/*
 * abi_oracle.cpp - Blueprint #2 v1: MSVC same-binary ABI / C++ EH / CRT / STL oracle plus the
 * nonvolatile register-preservation invariant (abi_regs_<arch>.asm).
 *
 * Build: tools/win_probe/abi/build_msvc.cmd <x64|x86> <outdir>; run "abi_oracle.exe > abi.tsv"
 * with abi_dll.dll next to the exe. The same binaries run on Windows and on Titania.
 * Fatal cases re-spawn "abi_oracle.exe --case K"; the parent records exit code and stdout.
 *
 * Output: oracle-TSV v2, one deterministic row per case:  <key>\t<status>\t<ret>\t<err>\t<detail>
 *   eh.*   C++ EH (incl. cross-DLL both ways)      seh.*  SEH x C++
 *   crt.*  UCRT/vcruntime startup, teardown, stdio, strtod, fenv, locale, fd layer
 *   stl.*  msvcp140 over the OS (threads, sync, filesystem, chrono, charconv)
 *   regs.* ret = clobber mask (0 = ABI clean), err = GetLastError after (UNCH = untouched),
 *          detail = normalized API return
 *   cb.*   ret = 1 when a Windows-invoked callback ran with rsp % 16 == 8 (x64; x86: 4-aligned)
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _CRT_NONSTDC_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <winternl.h>
#include <direct.h>
#include <fcntl.h>
#include <float.h>
#include <io.h>
#include <locale.h>
#include <process.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/stat.h>
#include <algorithm>
#include <atomic>
#include <barrier>
#include <cerrno>
#include <cfenv>
#include <charconv>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <cwchar>
#include <exception>
#include <filesystem>
#include <format>
#include <fstream>
#include <future>
#include <iterator>
#include <latch>
#include <mutex>
#include <random>
#include <semaphore>
#include <shared_mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <thread>
#include <typeinfo>
#include <vector>
#include "abi_shared.h"

#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma warning(disable : 4702 4717) /* unreachable code; deliberate infinite recursion */
#endif

#define NOINLINE __declspec(noinline)
namespace fs = std::filesystem;

extern "C" uintptr_t __security_cookie;
extern "C" volatile LONG abi_cb_seen;
extern "C" void *volatile abi_cb_target;
extern "C" void abi_cb_thunk(void);
#ifdef _WIN64
extern "C" uint64_t abi_call_check_regs_n(void *fn, uint64_t nargs, const uint64_t *args,
                                          uint64_t *ret_out);
#else
extern "C" uint32_t abi_call_check_regs_stdcall(void *fn, uint32_t nargs, const uint32_t *args,
                                                uint32_t *ret_out);
#endif

/* ------------------------------------------------------------------ output */

static std::string fmt(const char *f, ...)
{
    char b[1200];
    va_list ap;
    va_start(ap, f);
    vsnprintf(b, sizeof b, f, ap);
    va_end(ap);
    return b;
}

static void row(const char *key, const char *status, const std::string &ret, const char *err,
                const std::string &detail)
{
    std::string d;
    for (unsigned char c : detail) /* TSV-safe and ASCII-only: escape tabs, newlines, raw bytes */
        d += c >= 0x20 && c < 0x7f ? std::string(1, (char)c) : c == '\t' || c == '\r' || c == '\n' ? " " : fmt("\\x%02x", c);
    if (d.empty())
        d = "-";
    while (d.size() > 1 && d.back() == ' ')
        d.pop_back();
    printf("%s\t%s\t%s\t%s\t%s\n", key, status, ret.c_str(), err, d.c_str());
}

static void okd(const char *key, long long v, const std::string &detail = "")
{
    row(key, "OK", fmt("%lld", v), "-", detail);
}

static void okx(const char *key, unsigned long long v, const std::string &detail = "")
{
    row(key, "OK", fmt("0x%llx", v), "-", detail);
}

static std::string hexs(const void *p, size_t n)
{
    std::string s;
    for (size_t i = 0; i < n; ++i)
        s += fmt("%02x", ((const unsigned char *)p)[i]);
    return s;
}

static uint64_t dbits(double d)
{
    uint64_t u;
    memcpy(&u, &d, 8);
    return u;
}

static double bitsd(uint64_t u)
{
    double d;
    memcpy(&d, &u, 8);
    return d;
}

static void out_char(char c) /* child traces: straight to the handle, safe during teardown */
{
    DWORD n;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &c, 1, &n, nullptr);
}

static volatile int g_sink;

/* ------------------------------------------------------------------ eh.* */

static std::string g_tr;
struct Tr {
    char c;
    explicit Tr(char ch) : c(ch) {}
    ~Tr() { g_tr += c; }
};

NOINLINE static void throw_int(int v) { throw v; }
NOINLINE static void throw_err(int c) { throw AbiErr(c); }
static void exe_thrower(void) { throw_err(21); }

NOINLINE static void unwind3(void) { Tr t('3'); throw_int(3); }
NOINLINE static void unwind2(void) { Tr t('2'); unwind3(); }
NOINLINE static void unwind1(void) { Tr t('1'); unwind2(); }

struct ArrElem {
    static int n;
    int id;
    ArrElem() : id(++n) { if (id == 3) throw_int(3); }
    ~ArrElem() { g_tr += (char)('0' + id); }
};
int ArrElem::n;

struct Thrower {
    Thrower() { throw_int(7); }
};
struct Members {
    Tr a{'a'};
    Thrower t;
    Tr b{'b'};
};
struct NewThrower {
    NewThrower() { throw_int(8); }
    static void *operator new(size_t n) { return ::operator new(n); }
    static void operator delete(void *p) { g_tr += 'd'; ::operator delete(p); }
};
struct FuncTry {
    Thrower t;
    FuncTry() try : t() {
    } catch (...) {
        g_tr += 'h';
    }
};

static int g_uncaught_dtor = -1;
struct UncaughtProbe {
    ~UncaughtProbe() { g_uncaught_dtor = std::uncaught_exceptions(); }
};
struct CatchInDtor {
    ~CatchInDtor()
    {
        try {
            throw_int(2);
        } catch (int) {
            g_tr += 'i';
        }
    }
};

NOINLINE static int deep(int n)
{
    Tr t('.');
    if (n == 0)
        throw_int(200);
    return deep(n - 1) + 1;
}

static int cmp_throw(const void *, const void *) { throw AbiErr(11); }
using qsort_t = void (*)(void *, size_t, size_t, int (*)(const void *, const void *));
static qsort_t volatile g_qsort = qsort; /* opaque: /EHsc assumes extern "C" qsort never throws */

static jmp_buf g_jb;
NOINLINE static void lj_inner(void) { Tr t('l'); longjmp(g_jb, 3); }
NOINLINE static int lj_test(void) /* MSVC x64 longjmp unwinds: records whether dtors ran */
{
    volatile int r = setjmp(g_jb);
    if (r == 0)
        lj_inner();
    return r;
}

template <class F> static void eh_case(const char *key, F body)
{
    g_tr.clear();
    try {
        body();
    } catch (...) {
        row(key, "EXC:escaped", "-", "-", g_tr);
    }
}

static std::string ecode(const std::error_code &ec)
{
    return fmt("ec=%d cat=%s msg=%s", ec.value(), ec.category().name(), ec.message().c_str());
}

static void eh_section(void)
{
    eh_case("eh.int", [] { try { throw_int(42); } catch (int v) { okd("eh.int", v); } });
    eh_case("eh.int_cref", [] { try { throw_int(43); } catch (const int &v) { okd("eh.int_cref", v); } });
    eh_case("eh.class_val", [] { try { throw_err(5); } catch (AbiErr e) { okd("eh.class_val", e.code, e.what()); } });
    eh_case("eh.class_ref", [] { try { throw_err(6); } catch (AbiErr &e) { okd("eh.class_ref", e.code, e.what()); } });
    eh_case("eh.base_ref", [] { try { throw_err(7); } catch (AbiBase &e) { okd("eh.base_ref", e.code, e.what()); } });
    eh_case("eh.base_val_slice", [] { try { throw_err(8); } catch (AbiBase e) { okd("eh.base_val_slice", e.code, e.what()); } });
    eh_case("eh.order_first_match", [] {
        try { throw_err(9); } catch (AbiBase &) { okd("eh.order_first_match", 1, "base"); }
    });
    eh_case("eh.ptr_to_base", [] {
        static AbiErr se(12);
        try { throw &se; } catch (AbiBase *p) { okd("eh.ptr_to_base", p->code, p == &se ? "same" : "diff"); }
    });
    eh_case("eh.ptr_void", [] {
        static AbiErr se(13);
        try { throw &se; } catch (void *p) { okd("eh.ptr_void", p == &se); }
    });
    eh_case("eh.ptr_const", [] {
        static int x = 14;
        try { throw &x; } catch (const int *p) { okd("eh.ptr_const", *p); }
    });
    eh_case("eh.nullptr_as_ptr", [] {
        try { throw nullptr; } catch (int *p) { okd("eh.nullptr_as_ptr", p == nullptr, "int*"); } catch (...) { okd("eh.nullptr_as_ptr", 0, "ellipsis"); }
    });
    eh_case("eh.cstr", [] { try { throw "abc"; } catch (const char *s) { okd("eh.cstr", 1, s); } });
    eh_case("eh.ellipsis", [] { try { throw 1.5; } catch (int) { okd("eh.ellipsis", 0); } catch (...) { okd("eh.ellipsis", 1); } });
    eh_case("eh.no_int_to_long", [] { try { throw_int(1); } catch (long) { okd("eh.no_int_to_long", 0, "long"); } catch (int) { okd("eh.no_int_to_long", 1, "int"); } });
    eh_case("eh.rethrow_ref", [] {
        try { try { throw_err(5); } catch (AbiErr &e) { e.code++; throw; } } catch (AbiErr &e) { okd("eh.rethrow_ref", e.code); }
    });
    eh_case("eh.rethrow_copy", [] {
        try { try { throw_err(5); } catch (AbiErr e) { e.code++; throw; } } catch (AbiErr &e) { okd("eh.rethrow_copy", e.code); }
    });
    eh_case("eh.nested_try_in_catch", [] {
        try { throw_int(1); } catch (int a) { try { throw_int(a + 1); } catch (int b) { okd("eh.nested_try_in_catch", a * 10 + b); } }
    });
    eh_case("eh.rethrow_after_inner", [] {
        try { try { throw_int(4); } catch (int) { try { throw_int(9); } catch (int) {} throw; } } catch (int v) { okd("eh.rethrow_after_inner", v); }
    });
    eh_case("eh.throw_new_in_catch", [] {
        try { try { throw_int(1); } catch (int) { throw_err(3); } } catch (AbiErr &e) { okd("eh.throw_new_in_catch", e.code); }
    });
    eh_case("eh.dtor_unwind", [] {
        try { Tr a('a'); { Tr b('b'); throw_int(1); } } catch (int) { g_tr += 'C'; }
        okd("eh.dtor_unwind", 1, g_tr);
    });
    eh_case("eh.dtor_frames", [] {
        try { unwind1(); } catch (int v) { g_tr += (char)('0' + v); }
        okd("eh.dtor_frames", 1, g_tr);
    });
    eh_case("eh.array_ctor_throw", [] {
        ArrElem::n = 0;
        try { ArrElem arr[5]; (void)arr; } catch (int) { g_tr += 'C'; }
        okd("eh.array_ctor_throw", 1, g_tr);
    });
    eh_case("eh.member_ctor_throw", [] {
        try { Members m; (void)m; } catch (int v) { g_tr += (char)('0' + v); }
        okd("eh.member_ctor_throw", 1, g_tr);
    });
    eh_case("eh.new_ctor_throw", [] {
        try { NewThrower *p = new NewThrower; (void)p; } catch (int) { g_tr += 'C'; }
        okd("eh.new_ctor_throw", 1, g_tr);
    });
    eh_case("eh.func_try_ctor", [] {
        try { FuncTry f; (void)f; } catch (int v) { g_tr += (char)('0' + v); }
        okd("eh.func_try_ctor", 1, g_tr);
    });
    eh_case("eh.catch_in_dtor", [] {
        try { CatchInDtor c; throw_int(1); } catch (int v) { okd("eh.catch_in_dtor", v, g_tr); }
    });
    eh_case("eh.deep_200", [] {
        try { deep(200); } catch (int v) { okd("eh.deep_200", v, fmt("dtors=%zu", g_tr.size())); }
    });
    eh_case("eh.loop_1000", [] {
        long s = 0;
        for (int i = 0; i < 1000; ++i)
            try { throw_int(i); } catch (int v) { s += v; }
        okd("eh.loop_1000", s);
    });
    eh_case("eh.exception_ptr", [] {
        std::exception_ptr p;
        try { throw_err(9); } catch (...) { p = std::current_exception(); }
        try { std::rethrow_exception(p); } catch (AbiErr &e) { okd("eh.exception_ptr", e.code, p ? "nonnull" : "null"); }
    });
    eh_case("eh.exception_ptr_none", [] { okd("eh.exception_ptr_none", std::current_exception() == nullptr); });
    eh_case("eh.make_exception_ptr", [] {
        try { std::rethrow_exception(std::make_exception_ptr(std::runtime_error("rt"))); } catch (std::exception &e) { okd("eh.make_exception_ptr", 1, e.what()); }
    });
    eh_case("eh.nested_exception", [] {
        try {
            try { throw_int(31); } catch (...) { std::throw_with_nested(std::runtime_error("outer")); }
        } catch (std::exception &e) {
            int inner = 0;
            try { std::rethrow_if_nested(e); } catch (int v) { inner = v; }
            okd("eh.nested_exception", inner, e.what());
        }
    });
    eh_case("eh.uncaught_none", [] { okd("eh.uncaught_none", std::uncaught_exceptions()); });
    eh_case("eh.uncaught_in_dtor", [] {
        try { UncaughtProbe u; throw_int(1); } catch (int) { okd("eh.uncaught_in_dtor", g_uncaught_dtor, fmt("in_catch=%d", std::uncaught_exceptions())); }
    });
    eh_case("eh.bad_alloc", [] {
        try { volatile size_t n = SIZE_MAX / 2; g_sink = ((char *)::operator new(n))[0]; } catch (std::bad_alloc &e) { okd("eh.bad_alloc", 1, e.what()); }
    });
    eh_case("eh.bad_array_new_length", [] {
        try { volatile size_t n = SIZE_MAX / 2; int *p = new int[n]; g_sink = p[0]; } catch (std::bad_array_new_length &e) { okd("eh.bad_array_new_length", 1, e.what()); } catch (std::bad_alloc &e) { okd("eh.bad_array_new_length", 0, e.what()); }
    });
    eh_case("eh.bad_cast", [] {
        AbiBase b(1);
        AbiBase *volatile pb = &b;
        try { g_sink = dynamic_cast<AbiErr &>(*pb).code; } catch (std::bad_cast &e) { okd("eh.bad_cast", 1, e.what()); }
    });
    eh_case("eh.bad_typeid", [] {
        AbiBase *volatile pb = nullptr;
        try { g_sink = (int)typeid(*pb).hash_code(); } catch (std::bad_typeid &e) { okd("eh.bad_typeid", 1, e.what()); }
    });
    eh_case("eh.vector_at", [] {
        std::vector<int> v(3);
        try { g_sink = v.at(5); } catch (std::out_of_range &e) { okd("eh.vector_at", 1, e.what()); }
    });
    eh_case("eh.string_at", [] {
        std::string s("a");
        try { g_sink = s.at(9); } catch (std::out_of_range &e) { okd("eh.string_at", 1, e.what()); }
    });
    eh_case("eh.stoi_invalid", [] { try { g_sink = std::stoi("x"); } catch (std::invalid_argument &e) { okd("eh.stoi_invalid", 1, e.what()); } });
    eh_case("eh.stoi_range", [] { try { g_sink = std::stoi("99999999999"); } catch (std::out_of_range &e) { okd("eh.stoi_range", 1, e.what()); } });
    eh_case("eh.system_error", [] {
        try { throw std::system_error(std::error_code(ERROR_FILE_NOT_FOUND, std::system_category()), "op"); } catch (std::system_error &e) { okd("eh.system_error", e.code().value(), fmt("what=%s %s", e.what(), ecode(e.code()).c_str())); }
    });
    eh_case("eh.system_msg_access", [] { okd("eh.system_msg_access", 5, ecode(std::error_code(ERROR_ACCESS_DENIED, std::system_category()))); });
    eh_case("eh.system_msg_unknown", [] { okd("eh.system_msg_unknown", 0x7fff1234, ecode(std::error_code(0x7fff1234, std::system_category()))); });
    eh_case("eh.generic_msg", [] { okd("eh.generic_msg", 13, ecode(std::make_error_code(std::errc::permission_denied))); });
    eh_case("eh.system_to_generic", [] {
        std::error_condition c = std::system_category().default_error_condition(ERROR_ACCESS_DENIED);
        okd("eh.system_to_generic", c.value(), c.category().name());
    });
    eh_case("eh.cross_dll_int", [] { try { abi_dll_throw_int(7); } catch (int v) { okd("eh.cross_dll_int", v); } });
    eh_case("eh.cross_dll_obj_base", [] { try { abi_dll_throw_obj(9); } catch (AbiBase &e) { okd("eh.cross_dll_obj_base", e.code, e.what()); } });
    eh_case("eh.cross_dll_obj_exact", [] { try { abi_dll_throw_obj(10); } catch (AbiErr e) { okd("eh.cross_dll_obj_exact", e.code, e.what()); } });
    eh_case("eh.cross_dll_std", [] { try { abi_dll_throw_std("dll"); } catch (std::exception &e) { okd("eh.cross_dll_std", 1, e.what()); } });
    eh_case("eh.cross_dll_catch_exe_throw", [] { okd("eh.cross_dll_catch_exe_throw", abi_dll_catch_obj(exe_thrower)); });
    eh_case("eh.cross_dll_rethrow", [] {
        abi_dll_trace_reset();
        try { abi_dll_rethrow_callback(exe_thrower); } catch (AbiErr &e) { okd("eh.cross_dll_rethrow", e.code, abi_dll_trace()); }
    });
    eh_case("eh.through_qsort", [] {
        int a[4] = {3, 1, 2, 0};
        try { g_qsort(a, 4, sizeof a[0], cmp_throw); } catch (AbiErr &e) { okd("eh.through_qsort", e.code); }
    });
    eh_case("eh.thread_promise", [] {
        std::promise<int> pr;
        std::future<int> fu = pr.get_future();
        std::thread t([&] { try { throw_err(17); } catch (...) { pr.set_exception(std::current_exception()); } });
        t.join();
        try { g_sink = fu.get(); } catch (AbiErr &e) { okd("eh.thread_promise", e.code); }
    });
    eh_case("eh.async", [] {
        auto f = std::async(std::launch::async, [] { throw_err(4); return 0; });
        try { g_sink = f.get(); } catch (AbiErr &e) { okd("eh.async", e.code); }
    });

    g_tr.clear();
    okd("seh.longjmp_dtor", lj_test(), g_tr);
}

/* ------------------------------------------------------------------ seh.* (MSVC only) */

#ifdef _MSC_VER
static char g_seh[16];
static int g_sehn;
static void seh_tr(char c) { if (g_sehn < 15) g_seh[g_sehn++] = c; }

static int seh_finally_return(void)
{
    __try {
        return 1;
    } __finally {
        seh_tr(AbnormalTermination() ? 'A' : 'N');
    }
    return 0;
}

static int filt_info(EXCEPTION_POINTERS *ep, ULONG_PTR *i)
{
    i[0] = ep->ExceptionRecord->NumberParameters;
    i[1] = ep->ExceptionRecord->ExceptionInformation[0];
    i[2] = ep->ExceptionRecord->ExceptionInformation[1];
    i[3] = ep->ExceptionRecord->ExceptionFlags;
    return EXCEPTION_EXECUTE_HANDLER;
}

static DWORD seh_av(ULONG_PTR *i)
{
    __try {
        *(volatile int *)(uintptr_t)0x10 = 1;
    } __except (filt_info(GetExceptionInformation(), i)) {
        return GetExceptionCode();
    }
    return 0;
}

static DWORD seh_div0(void)
{
    volatile int z = 0;
    __try {
        g_sink = 10 / z;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return 0;
}

static int g_cont;
static int filt_continue(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE0AB0001)
        return EXCEPTION_CONTINUE_SEARCH;
    g_cont++;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static int seh_continue(void)
{
    __try {
        RaiseException(0xE0AB0001, 0, 0, nullptr);
        return g_cont + 10;
    } __except (filt_continue(GetExceptionInformation())) {
        return -1;
    }
    return 0;
}

static DWORD seh_noncontinuable(void)
{
    __try {
        __try {
            RaiseException(0xE0AB0002, EXCEPTION_NONCONTINUABLE, 0, nullptr);
        } __except (GetExceptionCode() == 0xE0AB0002 ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH) {
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
    return 0;
}

static int filt_mark(void) { seh_tr('F'); return EXCEPTION_EXECUTE_HANDLER; }
static void seh_inner_finally(void)
{
    __try {
        RaiseException(0xE0AB0003, 0, 0, nullptr);
    } __finally {
        seh_tr('f');
    }
}
static void seh_order(void)
{
    __try {
        seh_inner_finally();
    } __except (filt_mark()) {
        seh_tr('h');
    }
}

static DWORD seh_cpp(ULONG_PTR *i)
{
    __try {
        throw_int(5);
    } __except (filt_info(GetExceptionInformation(), i)) {
        return GetExceptionCode();
    }
    return 0;
}

static DWORD seh_many_params(ULONG_PTR *i)
{
    ULONG_PTR args[20] = {7, 8};
    __try {
        RaiseException(0xE0AB0004, 0, 20, args);
    } __except (filt_info(GetExceptionInformation(), i)) {
        return GetExceptionCode();
    }
    return 0;
}

static void seh_section(void)
{
    ULONG_PTR i[4] = {};
    g_sehn = 0;
    int r = seh_finally_return();
    okd("seh.finally_return", r, std::string(g_seh, g_sehn));
    DWORD c = seh_av(i);
    okx("seh.av_write", c, fmt("np=%u rw=%u addr=0x%llx", (unsigned)i[0], (unsigned)i[1], (unsigned long long)i[2]));
    okx("seh.int_div0", seh_div0());
    okd("seh.except_continue", seh_continue(), fmt("filter_calls=%d", g_cont));
    okx("seh.noncontinuable", seh_noncontinuable());
    g_sehn = 0;
    seh_order();
    okd("seh.filter_finally_order", 1, std::string(g_seh, g_sehn));
    memset(i, 0, sizeof i);
    c = seh_cpp(i);
    okx("seh.cpp_as_seh", c, fmt("np=%u magic=0x%llx", (unsigned)i[0], (unsigned long long)i[1]));
    memset(i, 0, sizeof i);
    c = seh_many_params(i);
    okx("seh.raise_20_params", c, fmt("np=%u p0=%u p1=%u flags=%u", (unsigned)i[0], (unsigned)i[1], (unsigned)i[2], (unsigned)i[3]));
}
#else
static void seh_section(void)
{
    static const char *k[] = {"seh.finally_return", "seh.av_write", "seh.int_div0", "seh.except_continue",
                              "seh.noncontinuable", "seh.filter_finally_order", "seh.cpp_as_seh", "seh.raise_20_params"};
    for (const char *key : k)
        row(key, "SKIP:nomsvc", "-", "-", "");
}
#endif

/* ------------------------------------------------------------------ crt.* */

static void __cdecl inv_param_noop(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t) {}

static void pf(const char *key, const char *f, ...)
{
    char b[1100];
    memset(b, 0x7e, sizeof b);
    errno = 0;
    va_list ap;
    va_start(ap, f);
    int r = vsnprintf(b, sizeof b, f, ap);
    va_end(ap);
    int e = errno;
    b[sizeof b - 1] = 0;
    row(key, "OK", fmt("%d", r), fmt("%d", e).c_str(), r >= 0 ? b : "");
}

static void strtod_case(const char *key, const char *s)
{
    char *end = nullptr;
    errno = 0;
    double v = strtod(s, &end);
    int e = errno;
    row(key, "OK", fmt("0x%016llx", (unsigned long long)dbits(v)), fmt("%d", e).c_str(),
        fmt("end=%d", (int)(end - s)));
}

static void math_case(const char *key, double v)
{
    int e = errno;
    row(key, "OK", fmt("0x%016llx", (unsigned long long)dbits(v)), fmt("%d", e).c_str(), "");
}

static volatile LONG g_exe_magic;
static int exe_magic_init(void)
{
    Sleep(30);
    return InterlockedIncrement(&g_exe_magic);
}
NOINLINE static int exe_magic(void)
{
    static const int v = exe_magic_init();
    return v;
}

template <class F> static std::string race8(F f, int *first)
{
    HANDLE go = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    int res[8] = {};
    std::vector<std::thread> ts;
    for (int i = 0; i < 8; ++i)
        ts.emplace_back([&, i] { WaitForSingleObject(go, INFINITE); res[i] = f(); });
    Sleep(20);
    SetEvent(go);
    for (auto &t : ts)
        t.join();
    CloseHandle(go);
    bool same = true;
    for (int i = 1; i < 8; ++i)
        same &= res[i] == res[0];
    *first = res[0];
    return fmt("all_same=%d", same);
}

struct ExeTls {
    int v = 0;
    ~ExeTls() { abi_dll_trace_add('e'); }
};
static thread_local ExeTls tl_exe;

static void sig_handler(int s) { g_sink = s; }
static unsigned __stdcall thr_endthreadex(void *) { _endthreadex(77); return 0; }

static void crt_section(void)
{
#ifdef _WIN64
    const uintptr_t def_cookie = 0x00002B992DDFA232ull;
    const bool hi16 = (__security_cookie >> 48) == 0;
#else
    const uintptr_t def_cookie = 0xBB40E64Eu;
    const bool hi16 = true;
#endif
    okd("crt.security_cookie", __security_cookie != def_cookie && __security_cookie != 0,
        fmt("hi16zero=%d", hi16));

    int first = 0;
    std::string d = race8([] { return exe_magic(); }, &first);
    okd("crt.magic_static_exe", first, d + fmt(" ctors=%ld", g_exe_magic));
    d = race8([] { return abi_dll_magic_static(30); }, &first);
    okd("crt.magic_static_dll", first, d);

    abi_dll_trace_reset();
    std::thread([] { tl_exe.v++; abi_dll_tls_touch(); }).join();
    okd("crt.tls_dtor_order", 1, abi_dll_trace());

    /* printf family (UCRT formatting) */
    pf("crt.printf.a_1", "%a", 1.0);
    pf("crt.printf.a_0.1", "%a", 0.1);
    pf("crt.printf.a_neg0", "%a", -0.0);
    pf("crt.printf.a_denorm", "%a", bitsd(1));
    pf("crt.printf.A_255.5", "%A", 255.5);
    pf("crt.printf.a_prec3", "%.3a", 1.0 / 3);
    pf("crt.printf.a_dblmax", "%a", DBL_MAX);
    pf("crt.printf.g_1e-5", "%g", 1e-5);
    pf("crt.printf.g_1e-4", "%g", 1e-4);
    pf("crt.printf.g_123456789", "%g", 123456789.0);
    pf("crt.printf.g_100000", "%g", 100000.0);
    pf("crt.printf.g_1e6", "%g", 1e6);
    pf("crt.printf.G_1e-10", "%G", 1e-10);
    pf("crt.printf.#g_1", "%#g", 1.0);
    pf("crt.printf.17g_0.1", "%.17g", 0.1);
    pf("crt.printf.17g_dblmax", "%.17g", DBL_MAX);
    pf("crt.printf.17g_denorm", "%.17g", bitsd(1));
    pf("crt.printf.e_0", "%e", 0.0);
    pf("crt.printf.E_1.5e300", "%E", 1.5e300);
    pf("crt.printf.0e_1e100", "%.0e", 1e100);
    pf("crt.printf.f_1e300", "%f", 1e300);
    pf("crt.printf.0f_0.5", "%.0f", 0.5);
    pf("crt.printf.0f_1.5", "%.0f", 1.5);
    pf("crt.printf.0f_2.5", "%.0f", 2.5);
    pf("crt.printf.2f_2.675", "%.2f", 2.675);
    pf("crt.printf.#0f_1", "%#.0f", 1.0);
    pf("crt.printf.f_qnan", "%f", bitsd(0x7FF8000000000000ull));
    pf("crt.printf.f_neg_ind", "%f", bitsd(0xFFF8000000000000ull));
    pf("crt.printf.f_snan", "%f", bitsd(0x7FF0000000000001ull));
    pf("crt.printf.F_inf", "%F", HUGE_VAL);
    pf("crt.printf.e_neg_inf", "%e", -HUGE_VAL);
    pf("crt.printf.g_nan_payload", "%g", bitsd(0x7FF8000000001234ull));
    pf("crt.printf.010.4e", "%010.4e", -1.5);
    pf("crt.printf.08.3f", "%08.3f", -3.14159);
    pf("crt.printf.flags", "%+d|% d|%#o|%#x|%#X|%-5d|%5.2s|", 5, 5, 8, 255, 255, 42, "abcdef");
    pf("crt.printf.star_neg_width", "%*d|", -5, 42);
    pf("crt.printf.star_neg_prec", "%.*f", -1, 1.25);
    pf("crt.printf.lld_min", "%lld", LLONG_MIN);
    pf("crt.printf.llu_max", "%llu", ULLONG_MAX);
    pf("crt.printf.I64x", "%I64x", 0x123456789abcdefull);
    pf("crt.printf.zu_td_jd", "%zu %td %jd", (size_t)7, (ptrdiff_t)-8, (intmax_t)9);
    pf("crt.printf.hhd_hd", "%hhd %hd", 300, 70000);
    pf("crt.printf.p", "%p", (void *)(uintptr_t)0x1234);
    pf("crt.printf.c_lc", "%c%lc%%", 'A', (wint_t)L'B');
    pf("crt.printf.ls", "%ls", L"wide");
    pf("crt.printf.S", "%S", L"wide");
    pf("crt.printf.ls_nonascii_C", "%ls", L"\x00e4");
    pf("crt.printf.n_disabled", "%d%n", 1, &first);
    {
        char b[16];
        memset(b, 0x7e, sizeof b);
        int r = snprintf(b, 5, "%s", "hello world");
        okd("crt.snprintf_trunc", r, b);
        memset(b, 0x7e, sizeof b);
        r = _snprintf(b, 5, "%s", "hello world");
        okd("crt._snprintf_trunc", r, hexs(b, 6));
        errno = 0;
        b[0] = 'x';
        r = sprintf_s(b, 4, "%s", "hello");
        okd("crt.sprintf_s_overflow", r, fmt("b0=%d errno=%d", b[0], errno));
        okd("crt._scprintf", _scprintf("%d", 12345));
        errno = 0;
        r = strncpy_s(b, 4, "hello", _TRUNCATE);
        okd("crt.strncpy_s_truncate", r, b);
        wchar_t w[16];
        r = swprintf(w, 16, L"%s|%d", L"ab", 3);
        okd("crt.swprintf_s_is_wide", r, hexs(w, (r > 0 ? r : 0) * sizeof(wchar_t)));
    }

    /* strtod hard cases */
    strtod_case("crt.strtod.hex_1.8p1", "0x1.8p+1");
    strtod_case("crt.strtod.hex_dot8p1", "0x.8p1");
    strtod_case("crt.strtod.hex_min_denorm", "0X1P-1074");
    strtod_case("crt.strtod.hex_round_overflow", "0x1.fffffffffffff8p1023");
    strtod_case("crt.strtod.hex_bare", "0x");
    strtod_case("crt.strtod.denorm_min", "4.9406564584124654e-324");
    strtod_case("crt.strtod.half_denorm_min", "2.4703282292062328e-324");
    strtod_case("crt.strtod.dbl_min", "2.2250738585072014e-308");
    strtod_case("crt.strtod.below_dbl_min", "2.2250738585072011e-308");
    strtod_case("crt.strtod.1e-310", "1e-310");
    strtod_case("crt.strtod.1e-400", "1e-400");
    strtod_case("crt.strtod.1e400", "1e400");
    strtod_case("crt.strtod.dbl_max", "1.7976931348623157e308");
    strtod_case("crt.strtod.above_dbl_max", "1.7976931348623159e308");
    strtod_case("crt.strtod.2p53_plus1", "9007199254740993");
    strtod_case("crt.strtod.30_digits", "123456789012345678901234567890");
    strtod_case("crt.strtod.0.1", "0.1");
    strtod_case("crt.strtod.neg0", "-0");
    strtod_case("crt.strtod.nan", "nan");
    strtod_case("crt.strtod.nan_payload", "nan(123)");
    strtod_case("crt.strtod.nan_ind", "-nan(ind)");
    strtod_case("crt.strtod.neg_nan", "-nan");
    strtod_case("crt.strtod.inf", "inf");
    strtod_case("crt.strtod.infinity", "INFINITY");
    strtod_case("crt.strtod.infin", "infin");
    strtod_case("crt.strtod.ws_sign_tail", " \t+1.5e+3xyz");
    strtod_case("crt.strtod.e_no_digits", "1e");
    strtod_case("crt.strtod.dot", ".");
    strtod_case("crt.strtod.dot5", ".5");
    strtod_case("crt.strtod.empty", "");
    {
        static const wchar_t ws[] = L"  -2.5e-3z";
        wchar_t *we = nullptr;
        double v = wcstod(ws, &we);
        okx("crt.wcstod", dbits(v), fmt("end=%d", (int)(we - ws)));
        errno = 0;
        float f = strtof("1e-46", nullptr);
        uint32_t fb;
        memcpy(&fb, &f, 4);
        okx("crt.strtof_underflow", fb, fmt("errno=%d", errno));
        errno = 0;
        f = strtof("3.4028236e38", nullptr);
        memcpy(&fb, &f, 4);
        okx("crt.strtof_overflow", fb, fmt("errno=%d", errno));
        errno = 0;
        long l = strtol("0x1A", nullptr, 0);
        okd("crt.strtol_base0_hex", l, fmt("errno=%d", errno));
        errno = 0;
        unsigned long ul = strtoul("-1", nullptr, 10);
        okx("crt.strtoul_neg1", ul, fmt("errno=%d", errno));
        errno = 0;
        long long ll = strtoll("99999999999999999999", nullptr, 10);
        okd("crt.strtoll_overflow", ll, fmt("errno=%d", errno));
        char b[40];
        okd("crt._itoa_neg_hex", 1, _itoa(-255, b, 16));
        okd("crt._ui64toa_b36", 1, _ui64toa(1295, b, 36));
    }

    /* floating-point environment */
    {
        unsigned int cw = 0;
        errno_t r = _controlfp_s(&cw, 0, 0);
        okx("crt.controlfp.default", cw, fmt("r=%d", r));
        r = _controlfp_s(&cw, _RC_DOWN, _MCW_RC);
        volatile double h = 2.5, nh = -2.5;
        okx("crt.controlfp.rc_down", cw & _MCW_RC, fmt("r=%d fegetround=0x%x rint=%g,%g", r, fegetround(), rint(h), rint(nh)));
        _controlfp_s(&cw, _RC_NEAR, _MCW_RC);
        int fr = fesetround(FE_UPWARD);
        volatile double x11 = 1.1;
        okx("crt.fesetround.upward", _controlfp(0, 0) & _MCW_RC, fmt("r=%d nearbyint=%g", fr, nearbyint(x11)));
        fesetround(FE_TONEAREST);
        r = _controlfp_s(&cw, _PC_24, _MCW_PC);
        okx("crt.controlfp.pc24", r, fmt("cw=0x%x", cw));
        _controlfp_s(&cw, _PC_53, _MCW_PC);
        _controlfp_s(&cw, 0, 0);
        okx("crt.controlfp.after_restore", cw);
        _clearfp();
        volatile double one = 1.0, three = 3.0, zero = 0.0;
        g_sink = (int)(one / three * 3.0);
        okx("crt.statusfp.inexact", _statusfp() & 0x1F);
        feclearexcept(FE_ALL_EXCEPT);
        volatile double q = one / zero;
        (void)q;
        okx("crt.fetestexcept.divbyzero", fetestexcept(FE_ALL_EXCEPT));
        feclearexcept(FE_ALL_EXCEPT);
        okx("crt._fpclass.neg0", _fpclass(-0.0));
        okx("crt._fpclass.denorm", _fpclass(bitsd(1)));
        okx("crt._fpclass.qnan", _fpclass(bitsd(0x7FF8000000000000ull)));
    }

    /* math (ucrtbase): exact bits and errno */
    {
        volatile double m1 = -1.0, z = 0.0, big = 1000.0, two = 2.0, ten = 10.0;
        errno = 0; math_case("crt.math.sqrt_neg1", sqrt(m1));
        errno = 0; math_case("crt.math.log_0", log(z));
        errno = 0; math_case("crt.math.exp_1000", exp(big));
        errno = 0; math_case("crt.math.pow_0_neg1", pow(z, m1));
        errno = 0; math_case("crt.math.pow_2_0.5", pow(two, 0.5));
        errno = 0; math_case("crt.math.exp_1", exp(1.0 + z));
        errno = 0; math_case("crt.math.log_10", log(ten));
        errno = 0; math_case("crt.math.sin_1e22", sin(1e22 + z));
        errno = 0; math_case("crt.math.cos_0.5", cos(0.5 + z));
        errno = 0; math_case("crt.math.atan2_0_neg0", atan2(z, -z));
        errno = 0; math_case("crt.math.fmod_5.5_2", fmod(5.5 + z, two));
        errno = 0; math_case("crt.math.cbrt_27", cbrt(27.0 + z));
        errno = 0; math_case("crt.math.tan_1", tan(1.0 + z));
        errno = 0; math_case("crt.math.log10_1000", log10(big));
    }

    /* locale */
    {
        const char *l = setlocale(LC_ALL, ".UTF8");
        std::string ls = l ? l : "";
        for (char &c : ls)
            c = (char)tolower((unsigned char)c);
        bool utf8 = ls.size() > 5 && (ls.compare(ls.size() - 5, 5, ".utf8") == 0 || ls.compare(ls.size() - 6, 6, ".utf-8") == 0);
        okd("crt.setlocale_utf8", l != nullptr, fmt("utf8=%d mb_cur_max=%d cp=%u", utf8, (int)MB_CUR_MAX, ___lc_codepage_func()));
        const char *u8 = "a\xC3\xA4\xE2\x82\xAC\xF0\x9F\x98\x80";
        wchar_t w[16] = {};
        size_t n = mbstowcs(w, u8, 16);
        okd("crt.mbstowcs_utf8", (long long)n, hexs(w, (n < 16 ? n : 0) * sizeof(wchar_t)));
        char back[32] = {};
        n = wcstombs(back, w, sizeof back);
        okd("crt.wcstombs_utf8", (long long)n, strcmp(back, u8) == 0 ? "roundtrip" : "differs");
        errno = 0;
        n = mbstowcs(w, "\xC3\x28", 16);
        okd("crt.mbstowcs_invalid", (long long)n, fmt("errno=%d", errno));
        okd("crt.mblen_euro", mblen("\xE2\x82\xAC", 3));
        okx("crt.towupper_a_uml", towupper(L'\x00e4'));
        char b[32];
        int r = snprintf(b, sizeof b, "%ls", L"\x00e4\x20ac");
        okd("crt.printf_ls_utf8", r, r > 0 ? hexs(b, r) : "");
        l = setlocale(LC_ALL, "C");
        okd("crt.setlocale_C", 1, l ? l : "null");
        okd("crt.setlocale_bogus", setlocale(LC_ALL, "xx_no_such_locale") != nullptr);
        okd("crt.localeconv_point", 1, localeconv()->decimal_point);
    }

    /* fd layer, errno/_doserrno, invalid-parameter returns */
    {
        okd("crt._get_osfhandle_stdout", _get_osfhandle(_fileno(stdout)) == (intptr_t)GetStdHandle(STD_OUTPUT_HANDLE));
        errno = 0;
        _doserrno = 0;
        intptr_t h = _get_osfhandle(9999);
        okd("crt._get_osfhandle_bad", (long long)h, fmt("errno=%d doserrno=%lu", errno, _doserrno));
        errno = 0;
        _doserrno = 0;
        int fd = _open("abi_oracle_no_such_file.txt", _O_RDONLY);
        okd("crt._open_missing", fd, fmt("errno=%d doserrno=%lu", errno, _doserrno));
        errno = 0;
        int wr = _write(9999, "x", 1);
        okd("crt._write_badfd", wr, fmt("errno=%d", errno));
        errno = 0;
        FILE *f = fopen(nullptr, "r");
        okd("crt.fopen_null", f != nullptr, fmt("errno=%d", errno));
        errno = 0;
        f = fopen("abi_x.txt", "rw");
        okd("crt.fopen_bad_mode", f != nullptr, fmt("errno=%d", errno));
        okd("crt._fileno_stdin", _fileno(stdin));
        wchar_t tp[MAX_PATH], tf[MAX_PATH];
        GetTempPathW(MAX_PATH, tp);
        GetTempFileNameW(tp, L"abi", 0, tf);
        HANDLE fh = CreateFileW(tf, GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, nullptr);
        fd = _open_osfhandle((intptr_t)fh, _O_RDWR | _O_BINARY);
        okd("crt._open_osfhandle", fd >= 3, fmt("same=%d", _get_osfhandle(fd) == (intptr_t)fh));
        int w = _write(fd, "hello", 5);
        long pos = _lseek(fd, 0, SEEK_CUR);
        okd("crt._write_lseek", w, fmt("pos=%ld", pos));
        okd("crt._close", _close(fd));
        f = _wfopen(tf, L"w+b");
        int pr = f ? fputs("abc\n", f) : -1;
        long tell = f ? ftell(f) : -1;
        if (f)
            rewind(f);
        char rb[8] = {};
        size_t rd = f ? fread(rb, 1, sizeof rb, f) : 0;
        int eof = f ? feof(f) != 0 : -1;
        int cl = f ? fclose(f) : -1;
        okd("crt.fopen_rw_cycle", (long long)rd, fmt("fputs_nonneg=%d tell=%ld eof=%d close=%d", pr >= 0, tell, eof, cl));
        _wremove(tf);
        okd("crt._waccess_tmp", _waccess(tp, 0));
        struct _stat64 st = {};
        int sr = _wstat64(tp, &st);
        okd("crt._wstat64_tmp", sr, fmt("isdir=%d", (st.st_mode & _S_IFDIR) != 0));
        errno = 0;
        sr = _wrmdir(L"abi_oracle_no_such_dir");
        okd("crt._wrmdir_missing", sr, fmt("errno=%d", errno));
    }

    /* misc UCRT */
    {
        srand(1);
        int r1 = rand(), r2 = rand(), r3 = rand();
        okd("crt.rand_seed1", r1, fmt("%d,%d", r2, r3));
        void *p = malloc(13);
        okd("crt._msize", (long long)_msize(p));
        errno = 0;
        void *q = realloc(p, 0);
        okd("crt.realloc_zero", q != nullptr, fmt("errno=%d", errno));
        free(q);
        errno = 0;
        p = calloc(SIZE_MAX / 2, 4);
        okd("crt.calloc_overflow", p != nullptr, fmt("errno=%d", errno));
        p = malloc(0);
        okd("crt.malloc_0", p != nullptr);
        free(p);
        p = _aligned_malloc(100, 64);
        okd("crt._aligned_malloc_64", p && ((uintptr_t)p & 63) == 0);
        _aligned_free(p);
        errno = 0;
        p = _aligned_malloc(100, 3);
        okd("crt._aligned_malloc_bad_align", p != nullptr, fmt("errno=%d", errno));
        errno_t pe = _putenv_s("ABI_ORACLE_X", "42");
        const char *gv = getenv("ABI_ORACLE_X");
        okd("crt._putenv_s", pe, fmt("getenv=%s", gv ? gv : "null"));
        char eb[8] = {};
        DWORD en = GetEnvironmentVariableA("ABI_ORACLE_X", eb, sizeof eb);
        okd("crt._putenv_s_win32_visible", en, eb);
        _putenv_s("ABI_ORACLE_X", "");
        okd("crt._putenv_s_remove", getenv("ABI_ORACLE_X") != nullptr);
        struct tm t = {};
        t.tm_year = 99; t.tm_mon = 11; t.tm_mday = 31; t.tm_hour = 23; t.tm_min = 59; t.tm_sec = 58; t.tm_wday = 5; t.tm_yday = 364;
        char sb[128];
        size_t sn = strftime(sb, sizeof sb, "%Y-%m-%d %H:%M:%S %a %b %j %U %w|%c|%x|%X|%p", &t);
        okd("crt.strftime_C", (long long)sn, sb);
        okd("crt._mkgmtime", (long long)_mkgmtime(&t));
        time_t z0 = 0;
        struct tm g = {};
        errno_t ge = gmtime_s(&g, &z0);
        okd("crt.gmtime_s_epoch", ge, fmt("%d-%d-%d wday=%d yday=%d", g.tm_year, g.tm_mon, g.tm_mday, g.tm_wday, g.tm_yday));
        char dr[8], di[32], fn[32], ex[16];
        errno_t se = _splitpath_s("C:\\a\\b.txt", dr, sizeof dr, di, sizeof di, fn, sizeof fn, ex, sizeof ex);
        okd("crt._splitpath_s", se, fmt("%s|%s|%s|%s", dr, di, fn, ex));
        okd("crt._stricmp", _stricmp("ABC", "abc"), fmt("wcsicmp=%d", _wcsicmp(L"ABC", L"abc")));
        okd("crt._getpid", _getpid() == (int)GetCurrentProcessId());
        unsigned tid = 0;
        HANDLE th = (HANDLE)_beginthreadex(nullptr, 0, thr_endthreadex, nullptr, 0, &tid);
        DWORD tc = 0;
        if (th) {
            WaitForSingleObject(th, 5000);
            GetExitCodeThread(th, &tc);
            CloseHandle(th);
        }
        okd("crt._beginthreadex_endthreadex", tc);
        g_sink = 0;
        auto old = signal(SIGINT, sig_handler);
        int rr = raise(SIGINT);
        okd("crt.signal_raise", rr, fmt("old_dfl=%d handled=%d", old == SIG_DFL, g_sink));
        signal(SIGINT, SIG_DFL);
    }
}

/* ------------------------------------------------------------------ stl.* */

static void stl_section(const fs::path &base)
{
    using namespace std::chrono;
    {
        int v = 0;
        std::thread t([&] { v = 42; });
        okd("stl.thread.join", (t.join(), v));
        HANDLE e = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        std::thread([e] { SetEvent(e); }).detach();
        okd("stl.thread.detach", WaitForSingleObject(e, 5000));
        CloseHandle(e);
        SYSTEM_INFO si;
        GetSystemInfo(&si);
        unsigned hc = std::thread::hardware_concurrency();
        okd("stl.thread.hardware_concurrency", hc > 0, fmt("eq_sysinfo=%d", hc == si.dwNumberOfProcessors));
        std::thread::id other;
        std::thread([&] { other = std::this_thread::get_id(); }).join();
        okd("stl.thread.id_distinct", other != std::this_thread::get_id());
    }
    {
        std::mutex m;
        long n = 0;
        std::vector<std::thread> ts;
        for (int i = 0; i < 4; ++i)
            ts.emplace_back([&] { for (int k = 0; k < 20000; ++k) { std::lock_guard<std::mutex> g(m); ++n; } });
        for (auto &t : ts)
            t.join();
        okd("stl.mutex.contended", n);
        m.lock();
        bool tl = true;
        std::thread([&] { tl = m.try_lock(); if (tl) m.unlock(); }).join();
        m.unlock();
        okd("stl.mutex.try_lock_held", tl);
        std::recursive_mutex rm;
        rm.lock();
        rm.lock();
        bool rt = rm.try_lock();
        rm.unlock(); rm.unlock();
        if (rt) rm.unlock();
        okd("stl.recursive_mutex", rt);
        std::timed_mutex tm;
        tm.lock();
        bool got = true;
        std::thread([&] { got = tm.try_lock_for(milliseconds(20)); if (got) tm.unlock(); }).join();
        tm.unlock();
        okd("stl.timed_mutex.try_lock_for", got);
    }
    {
        std::shared_mutex sm;
        sm.lock_shared();
        bool rs = false, wx = true;
        std::thread([&] { rs = sm.try_lock_shared(); if (rs) sm.unlock_shared(); wx = sm.try_lock(); if (wx) sm.unlock(); }).join();
        sm.unlock_shared();
        okd("stl.shared_mutex.readers", rs, fmt("writer_blocked=%d", !wx));
        sm.lock();
        std::thread([&] { rs = sm.try_lock_shared(); if (rs) sm.unlock_shared(); }).join();
        sm.unlock();
        okd("stl.shared_mutex.writer_excl", rs);
    }
    {
        std::mutex m;
        std::condition_variable cv;
        std::unique_lock<std::mutex> lk(m);
        okd("stl.cv.wait_for_timeout", cv.wait_for(lk, milliseconds(10)) == std::cv_status::timeout);
        okd("stl.cv.wait_for_pred_false", cv.wait_for(lk, milliseconds(10), [] { return false; }));
        bool ready = false;
        std::thread t([&] { Sleep(5); { std::lock_guard<std::mutex> g(m); ready = true; } cv.notify_one(); });
        bool w = cv.wait_for(lk, seconds(5), [&] { return ready; });
        lk.unlock();
        t.join();
        okd("stl.cv.notify", w);
        std::condition_variable_any cva;
        std::shared_mutex sm;
        std::unique_lock<std::shared_mutex> sl(sm);
        okd("stl.cv_any.wait_for_timeout", cva.wait_for(sl, milliseconds(10)) == std::cv_status::timeout);
    }
    {
        std::once_flag of;
        std::atomic<int> calls{0};
        std::vector<std::thread> ts;
        for (int i = 0; i < 8; ++i)
            ts.emplace_back([&] { std::call_once(of, [&] { Sleep(10); calls++; }); });
        for (auto &t : ts)
            t.join();
        okd("stl.call_once", calls.load());
        std::atomic<int> a{0};
        std::thread t([&] { Sleep(10); a = 1; a.notify_one(); });
        a.wait(0);
        t.join();
        okd("stl.atomic_wait", a.load());
        std::jthread jt([](std::stop_token st) { while (!st.stop_requested()) Sleep(1); });
        jt.request_stop();
        jt.join();
        okd("stl.jthread_stop", 1);
        std::counting_semaphore<2> sem(0);
        bool acq = sem.try_acquire_for(milliseconds(10));
        sem.release();
        okd("stl.semaphore", acq, fmt("after_release=%d", sem.try_acquire()));
        std::latch l(4);
        std::vector<std::thread> lt;
        for (int i = 0; i < 4; ++i)
            lt.emplace_back([&] { l.count_down(); });
        l.wait();
        for (auto &t2 : lt)
            t2.join();
        okd("stl.latch", l.try_wait());
        std::atomic<int> phases{0};
        auto done = [&]() noexcept { phases++; };
        std::barrier b(3, done);
        std::vector<std::thread> bt;
        for (int i = 0; i < 3; ++i)
            bt.emplace_back([&] { b.arrive_and_wait(); b.arrive_and_wait(); });
        for (auto &t2 : bt)
            t2.join();
        okd("stl.barrier", phases.load());
        okd("stl.async_get", std::async(std::launch::async, [] { return 7; }).get());
        std::promise<int> pr;
        okd("stl.future_wait_for_timeout", pr.get_future().wait_for(milliseconds(10)) == std::future_status::timeout);
        auto t0 = steady_clock::now();
        std::this_thread::sleep_for(milliseconds(1));
        okd("stl.sleep_for_1ms", steady_clock::now() - t0 >= milliseconds(1));
    }

    /* filesystem (error codes are Win32 values in system_category, message from FormatMessage) */
    {
        std::error_code ec;
        fs::path d = base / "a" / "b" / "c";
        bool c1 = fs::create_directories(d, ec);
        bool c2 = fs::create_directories(d, ec);
        okd("stl.fs.create_directories", c1, fmt("again=%d %s", c2, ecode(ec).c_str()));
        okd("stl.fs.is_directory", fs::is_directory(d), fmt("type=%d", (int)fs::status(d).type()));
        fs::file_status st = fs::status(base / "missing", ec);
        okd("stl.fs.status_missing", (int)st.type(), ecode(ec));
        fs::path canon = fs::canonical(base / "a" / "b" / ".." / "b" / "c", ec);
        okd("stl.fs.canonical", !ec && canon == fs::canonical(base) / "a" / "b" / "c", ecode(ec));
        canon = fs::canonical(base / "missing" / "x", ec);
        okd("stl.fs.canonical_missing", canon.empty(), ecode(ec));
        fs::path f = base / "file.txt";
        { std::ofstream o(f, std::ios::binary); o << "hello stl"; }
        std::ifstream in(f, std::ios::binary);
        std::string s((std::istreambuf_iterator<char>(in)), {});
        in.close();
        okd("stl.fs.fstream_roundtrip", (long long)fs::file_size(f), s);
        bool cd = fs::create_directories(f, ec);
        okd("stl.fs.create_directories_on_file", cd, ecode(ec));
        fs::permissions(f, fs::perms::owner_write | fs::perms::group_write | fs::perms::others_write, fs::perm_options::remove, ec);
        okx("stl.fs.permissions_readonly", (unsigned)fs::status(f).permissions(), ecode(ec));
        fs::permissions(f, fs::perms::owner_write, fs::perm_options::add, ec);
        okx("stl.fs.permissions_writable", (unsigned)fs::status(f).permissions(), ecode(ec));
        fs::resize_file(f, 4096, ec);
        okd("stl.fs.resize_file", (long long)fs::file_size(f), ecode(ec));
        auto ft = fs::file_time_type(fs::file_time_type::duration(132000000000000000LL));
        fs::last_write_time(f, ft, ec);
        okd("stl.fs.last_write_time", fs::last_write_time(f) == ft, ecode(ec));
        fs::copy_file(f, base / "copy.txt", fs::copy_options::overwrite_existing, ec);
        okd("stl.fs.copy_file", fs::exists(base / "copy.txt"), ecode(ec));
        bool cp2 = fs::copy_file(f, base / "copy.txt", ec);
        okd("stl.fs.copy_file_exists", cp2, ecode(ec));
        fs::rename(base / "copy.txt", f, ec);
        okd("stl.fs.rename_over", fs::exists(base / "copy.txt"), ecode(ec));
        { std::ofstream(base / "x"); std::ofstream(base / "y"); std::ofstream(base / L"\x00e4\x00f6\x20ac.txt"); }
        std::vector<std::wstring> names;
        for (auto &e : fs::directory_iterator(base))
            names.push_back(e.path().filename().wstring());
        std::sort(names.begin(), names.end());
        std::string ns;
        for (auto &n : names) {
            if (!ns.empty())
                ns += ',';
            for (wchar_t wc : n)
                ns += wc < 128 ? std::string(1, (char)wc) : fmt("\\u%04x", (unsigned)wc);
        }
        okd("stl.fs.directory_iterator", (long long)names.size(), ns);
        okd("stl.fs.nonascii_exists", fs::exists(base / L"\x00e4\x00f6\x20ac.txt"));
        fs::space_info sp = fs::space(base, ec);
        okd("stl.fs.space", sp.capacity > 0 && sp.available <= sp.capacity, ecode(ec));
        fs::path tdp = fs::temp_directory_path(ec);
        okd("stl.fs.temp_directory_path", fs::is_directory(tdp), ecode(ec));
        bool rm = fs::remove(base / "missing", ec);
        okd("stl.fs.remove_missing", rm, ecode(ec));
        std::uintmax_t cnt = fs::remove_all(base / "a", ec);
        okd("stl.fs.remove_all", (long long)cnt, ecode(ec));
    }

    /* chrono / charconv / format / iostream / random */
    {
        try { /* MSVC routes file_clock -> system_clock through utc_clock (leap-second tzdb) */
            auto epoch = clock_cast<system_clock>(file_clock::time_point{});
            okd("stl.chrono.file_clock_epoch", (long long)duration_cast<seconds>(epoch.time_since_epoch()).count());
            auto diff = clock_cast<system_clock>(file_clock::now()) - system_clock::now();
            okd("stl.chrono.file_clock_now", diff < seconds(2) && diff > seconds(-2));
        } catch (std::exception &e) {
            row("stl.chrono.file_clock_epoch", "EXC:cpp", "-", "-", e.what());
        }
        okd("stl.chrono.steady_period", (long long)steady_clock::period::den, fmt("num=%lld", (long long)steady_clock::period::num));
        okd("stl.chrono.system_period", (long long)system_clock::period::den, fmt("num=%lld", (long long)system_clock::period::num));
        auto s1 = steady_clock::now();
        auto s2 = steady_clock::now();
        okd("stl.chrono.steady_monotonic", s2 >= s1);

        char b[64];
        const double vals[] = {0.1, 1e23, bitsd(1), DBL_MAX, -0.0, 123456.0, 5e-324 * 3};
        const char *keys[] = {"stl.to_chars.0.1", "stl.to_chars.1e23", "stl.to_chars.denorm", "stl.to_chars.dblmax", "stl.to_chars.neg0", "stl.to_chars.123456", "stl.to_chars.3denorm"};
        for (int i = 0; i < 7; ++i) {
            auto r = std::to_chars(b, b + sizeof b, vals[i]);
            okd(keys[i], (int)r.ec, std::string(b, r.ptr));
        }
        auto r = std::to_chars(b, b + sizeof b, 1.0 / 3, std::chars_format::fixed, 20);
        okd("stl.to_chars.third_fixed20", (int)r.ec, std::string(b, r.ptr));
        r = std::to_chars(b, b + sizeof b, 1295, 36);
        okd("stl.to_chars.base36", (int)r.ec, std::string(b, r.ptr));
        r = std::to_chars(b, b + 2, 123456);
        okd("stl.to_chars.too_small", (int)r.ec);
        const char *fcs[] = {"1e-400", "1e400", "inf", "1.5e", "0x10", "nan(1)"};
        for (const char *s : fcs) {
            double v = 42;
            auto fr = std::from_chars(s, s + strlen(s), v);
            row(("stl.from_chars." + std::string(s)).c_str(), "OK", fmt("%d", (int)fr.ec), "-", fmt("bits=0x%016llx end=%d", (unsigned long long)dbits(v), (int)(fr.ptr - s)));
        }
        double hv = 0;
        const char *hs = "1.8p1";
        auto hr = std::from_chars(hs, hs + 5, hv, std::chars_format::hex);
        okx("stl.from_chars.hex", dbits(hv), fmt("ec=%d", (int)hr.ec));
        int iv = 0;
        const char *big = "99999999999";
        auto ir = std::from_chars(big, big + 11, iv);
        okd("stl.from_chars.int_overflow", (int)ir.ec, fmt("v=%d", iv));
        okd("stl.format", 1, std::format("{:>8.3f}|{:x}|{}|{:e}", 3.14159, 255, "s", 0.5));
        std::ostringstream os;
        os << 1.5 << ' ' << 1e300 << ' ' << std::hex << 255;
        okd("stl.ostringstream", 1, os.str());
        std::istringstream is("  3.25e2 x");
        double dv = 0;
        is >> dv;
        okd("stl.istringstream", (long long)dv, fmt("good=%d", (int)is.good()));
        std::random_device rd;
        okd("stl.random_device", (long long)rd.entropy(), fmt("call_ok=%d", (rd(), 1)));
        okd("stl.locale_classic", 1, std::locale::classic().name());
    }
}

/* ------------------------------------------------------------------ regs.* / cb.* */

/* return width matters: only the declared width of rax/eax is defined (BOOLEAN = al) */
enum Rk { R8, R16, R32, RSZ, B8, B16, B32, PTR, IGN };
static const DWORD GLE_SENT = 0x2BADC0DE;

static std::string mask_names(unsigned long long m)
{
#ifdef _WIN64
    static const char *n[] = {"rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15", "xmm6", "xmm7", "xmm8", "xmm9",
                              "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15", "mxcsr", "x87cw", "df", "rsp"};
#else
    static const char *n[] = {"ebx", "ebp", "edi", "esi", "b4", "b5", "b6", "b7", "b8", "b9", "b10", "b11",
                              "b12", "b13", "b14", "b15", "b16", "b17", "mxcsr", "x87cw", "df", "esp"};
#endif
    std::string s;
    for (int i = 0; i < 22; ++i)
        if (m & (1ull << i))
            s += std::string(s.empty() ? "" : ",") + n[i];
    if (m & 0x80000000ull)
        s += s.empty() ? "badargs" : ",badargs";
    return s;
}

static uintptr_t u(std::nullptr_t) { return 0; }
template <class T> static uintptr_t u(T v) { return (uintptr_t)v; }

template <class... A> static uintptr_t reg(const char *key, Rk k, const void *fn, A... a)
{
    if (!fn) {
        row(key, "SKIP:noapi", "-", "-", "");
        return 0;
    }
    uintptr_t args[sizeof...(A) + 1] = {u(a)...};
    uintptr_t ret = 0;
    SetLastError(GLE_SENT);
#ifdef _WIN64
    unsigned long long m = abi_call_check_regs_n((void *)fn, sizeof...(A), (const uint64_t *)args, (uint64_t *)&ret);
#else
    unsigned long long m = abi_call_check_regs_stdcall((void *)fn, sizeof...(A), (const uint32_t *)args, (uint32_t *)&ret);
#endif
    DWORD gle = GetLastError();
    std::string d;
    switch (k) {
    case R8: d = fmt("ret=0x%x", (unsigned)(ret & 0xFF)); break;
    case R16: d = fmt("ret=0x%x", (unsigned)(ret & 0xFFFF)); break;
    case R32: d = fmt("ret=0x%x", (unsigned)(ret & 0xFFFFFFFF)); break;
    case RSZ: d = fmt("ret=0x%llx", (unsigned long long)ret); break;
    case B8: d = fmt("ret=%d", (ret & 0xFF) != 0); break;
    case B16: d = fmt("ret=%d", (ret & 0xFFFF) != 0); break;
    case B32: d = fmt("ret=%d", (ret & 0xFFFFFFFF) != 0); break;
    case PTR: d = ret == 0 ? "ret=null" : ret == (uintptr_t)-1 ? "ret=-1" : "ret=nonnull"; break;
    case IGN: d = "ret=*"; break;
    }
    if (m)
        d += " clob=" + mask_names(m);
    row(key, "OK", fmt("0x%llx", m), gle == GLE_SENT ? "UNCH" : fmt("%lu", gle).c_str(), d);
    return ret;
}

static const void *ntp(const char *name) { return (const void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name); }
static const void *k32p(const char *name) { return (const void *)GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), name); }
#define FN(x) ((const void *)&(x))
#define FT(T, x) ((const void *)static_cast<T>(&(x))) /* overloaded in C++ headers */

static volatile LONG g_cb_calls;
static HANDLE g_cb_evt;
static void cb_begin(void *target)
{
    abi_cb_seen = 0;
    g_cb_calls = 0;
    ResetEvent(g_cb_evt);
    abi_cb_target = target;
}
static void cb_end(const char *key)
{
    LONG seen = abi_cb_seen, calls = g_cb_calls;
#ifdef _WIN64
    row(key, "OK", calls > 0 && seen == (1 << 8) ? "1" : "0", "-", fmt("ran=%d mod16=0x%04lx", calls > 0, seen));
#else
    bool a4 = (seen & ~0x1111) == 0;
    row(key, "OK", calls > 0 && a4 ? "1" : "0", "-", fmt("ran=%d align4=%d", calls > 0, a4));
#endif
}
template <class T> static T thunk_as() { return reinterpret_cast<T>(&abi_cb_thunk); }
static void cb_hit(void) { InterlockedIncrement(&g_cb_calls); SetEvent(g_cb_evt); }

static BOOL CALLBACK cb_enumwin(HWND, LPARAM) { cb_hit(); return TRUE; }
static int __cdecl cb_qsort(const void *a, const void *b) { cb_hit(); return *(const int *)a - *(const int *)b; }
static void CALLBACK cb_apc(ULONG_PTR) { cb_hit(); }
static LONG CALLBACK cb_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != 0xE0AB00EE)
        return EXCEPTION_CONTINUE_SEARCH;
    cb_hit();
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void WINAPI cb_fls(void *) { cb_hit(); }
static void CALLBACK cb_tpwork(PTP_CALLBACK_INSTANCE, void *, PTP_WORK) { cb_hit(); }
static void CALLBACK cb_tpsimple(PTP_CALLBACK_INSTANCE, void *) { cb_hit(); }
static void CALLBACK cb_wait(void *, BOOLEAN) { cb_hit(); }
static DWORD WINAPI cb_thread(void *) { cb_hit(); return 5; }
static unsigned __stdcall cb_beginthread(void *) { cb_hit(); return 6; }
static BOOL CALLBACK cb_initonce(PINIT_ONCE, void *, void **) { cb_hit(); return TRUE; }
static LRESULT CALLBACK cb_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    cb_hit();
    return m == WM_USER + 7 ? 0x55 : DefWindowProcW(h, m, w, l);
}

static void regs_section(const fs::path &base)
{
    g_cb_evt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE heap = GetProcessHeap();
    HANDLE cp = GetCurrentProcess(), ct = GetCurrentThread();
    static LARGE_INTEGER li, li2, zero_to;
    static FILETIME ft;
    static SYSTEMTIME st;
    static SYSTEM_INFO si;
    static MEMORY_BASIC_INFORMATION mbi;
    static DWORD dw, dw2;
    static ULONG_PTR up;
    static void *pv;
    static wchar_t wbuf[MAX_PATH];
    static char buf[256];

    /* time & scheduling */
    reg("regs.Sleep.0", IGN, FN(Sleep), 0);
    reg("regs.Sleep.1", IGN, FN(Sleep), 1);
    reg("regs.SleepEx.alertable", R32, FN(SleepEx), 0, TRUE);
    reg("regs.SwitchToThread", IGN, FN(SwitchToThread));
    reg("regs.QueryPerformanceCounter", R32, FN(QueryPerformanceCounter), &li);
    reg("regs.QueryPerformanceFrequency", R32, FN(QueryPerformanceFrequency), &li);
    reg("regs.GetTickCount", IGN, FN(GetTickCount));
    reg("regs.GetTickCount64", IGN, FN(GetTickCount64));
    reg("regs.GetSystemTimeAsFileTime", IGN, FN(GetSystemTimeAsFileTime), &ft);
    reg("regs.GetSystemTimePreciseAsFileTime", IGN, FN(GetSystemTimePreciseAsFileTime), &ft);
    reg("regs.GetLocalTime", IGN, FN(GetLocalTime), &st);
    reg("regs.FileTimeToSystemTime", R32, FN(FileTimeToSystemTime), &ft, &st);
    reg("regs.GetProcessTimes", R32, FN(GetProcessTimes), cp, &ft, &ft, &ft, &ft);
    li.QuadPart = -1;
    zero_to.QuadPart = 0;
    reg("regs.NtDelayExecution.ok", R32, ntp("NtDelayExecution"), FALSE, &li);
    reg("regs.NtDelayExecution.badptr", R32, ntp("NtDelayExecution"), FALSE, (void *)(uintptr_t)0x10);
    reg("regs.NtYieldExecution", IGN, ntp("NtYieldExecution"));
    reg("regs.NtQueryPerformanceCounter", R32, ntp("NtQueryPerformanceCounter"), &li, &li2);
    reg("regs.NtQueryPerformanceCounter.badptr", R32, ntp("NtQueryPerformanceCounter"), (void *)(uintptr_t)0x10, nullptr);
    reg("regs.RtlQueryPerformanceCounter", R8, ntp("RtlQueryPerformanceCounter"), &li);
    reg("regs.NtQuerySystemTime", R32, ntp("NtQuerySystemTime"), &li);
    reg("regs.NtQueryTimerResolution", R32, ntp("NtQueryTimerResolution"), &dw, &dw2, &dw);
    reg("regs.NtGetTickCount", IGN, ntp("NtGetTickCount"));

    /* heap */
    uintptr_t p = reg("regs.HeapAlloc.ok", PTR, FN(HeapAlloc), heap, 0, 64);
    reg("regs.HeapSize", RSZ, FN(HeapSize), heap, 0, p);
    p = reg("regs.HeapReAlloc", PTR, FN(HeapReAlloc), heap, 0, p, 4096);
    reg("regs.HeapValidate", B32, FN(HeapValidate), heap, 0, p);
    reg("regs.HeapFree.ok", R32, FN(HeapFree), heap, 0, p);
    reg("regs.HeapFree.null", R32, FN(HeapFree), heap, 0, nullptr);
    reg("regs.HeapAlloc.huge", PTR, FN(HeapAlloc), heap, 0, (SIZE_T)-1 - 0x1000);
    uintptr_t hh = reg("regs.HeapCreate", PTR, FN(HeapCreate), 0, 0, 0);
    p = reg("regs.HeapAlloc.zero_private", PTR, FN(HeapAlloc), hh, HEAP_ZERO_MEMORY, 100);
    reg("regs.HeapDestroy", R32, FN(HeapDestroy), hh);
    p = reg("regs.RtlAllocateHeap", PTR, ntp("RtlAllocateHeap"), heap, 0, 32);
    reg("regs.RtlSizeHeap", RSZ, ntp("RtlSizeHeap"), heap, 0, p);
    reg("regs.RtlFreeHeap", B8, ntp("RtlFreeHeap"), heap, 0, p);

    /* virtual memory */
    p = reg("regs.VirtualAlloc.ok", PTR, FN(VirtualAlloc), nullptr, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    reg("regs.VirtualQuery.ok", RSZ, FN(VirtualQuery), p, &mbi, sizeof mbi);
    reg("regs.VirtualQuery.short", RSZ, FN(VirtualQuery), p, &mbi, 1);
    reg("regs.VirtualProtect.ok", R32, FN(VirtualProtect), p, 4096, PAGE_READONLY, &dw);
    reg("regs.VirtualFree.ok", R32, FN(VirtualFree), p, 0, MEM_RELEASE);
    reg("regs.VirtualAlloc.zero_size", PTR, FN(VirtualAlloc), nullptr, 0, MEM_COMMIT, PAGE_READWRITE);
    reg("regs.VirtualFree.bad", R32, FN(VirtualFree), (void *)(uintptr_t)0x10000, 0, MEM_RELEASE);
    reg("regs.VirtualProtect.null", R32, FN(VirtualProtect), nullptr, 4096, PAGE_READONLY, &dw);
    pv = nullptr;
    SIZE_T sz = 65536, sz0 = 0;
    reg("regs.NtAllocateVirtualMemory", R32, ntp("NtAllocateVirtualMemory"), cp, &pv, 0, &sz, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    SIZE_T rl = 0;
    reg("regs.NtQueryVirtualMemory.ok", R32, ntp("NtQueryVirtualMemory"), cp, pv, 0, &mbi, sizeof mbi, &rl);
    reg("regs.NtQueryVirtualMemory.badclass", R32, ntp("NtQueryVirtualMemory"), cp, pv, 99, &mbi, sizeof mbi, &rl);
    void *pv2 = pv;
    SIZE_T psz = 4096;
    reg("regs.NtProtectVirtualMemory", R32, ntp("NtProtectVirtualMemory"), cp, &pv2, &psz, PAGE_READONLY, &dw);
    reg("regs.NtFreeVirtualMemory.ok", R32, ntp("NtFreeVirtualMemory"), cp, &pv, &sz0, MEM_RELEASE);
    pv = (void *)(uintptr_t)0x10000;
    sz0 = 0;
    reg("regs.NtFreeVirtualMemory.bad", R32, ntp("NtFreeVirtualMemory"), cp, &pv, &sz0, MEM_RELEASE);
    uintptr_t map = reg("regs.CreateFileMappingW", PTR, FN(CreateFileMappingW), INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0, 65536, nullptr);
    p = reg("regs.MapViewOfFile", PTR, FN(MapViewOfFile), map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    reg("regs.UnmapViewOfFile", R32, FN(UnmapViewOfFile), p);
    reg("regs.MapViewOfFile.null", PTR, FN(MapViewOfFile), nullptr, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    reg("regs.CloseHandle.mapping", R32, FN(CloseHandle), map);

    /* loader */
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    reg("regs.GetModuleHandleW.k32", PTR, FN(GetModuleHandleW), L"kernel32.dll");
    reg("regs.GetModuleHandleW.null", PTR, FN(GetModuleHandleW), nullptr);
    reg("regs.GetModuleHandleW.missing", PTR, FN(GetModuleHandleW), L"abi_no_such.dll");
    reg("regs.GetProcAddress.ok", PTR, FN(GetProcAddress), k32, "GetTickCount");
    reg("regs.GetProcAddress.missing", PTR, FN(GetProcAddress), k32, "AbiNoSuchExport");
    reg("regs.GetProcAddress.ordinal_bad", PTR, FN(GetProcAddress), k32, (void *)(uintptr_t)0xFFF0);
    uintptr_t lib = reg("regs.LoadLibraryW.k32", PTR, FN(LoadLibraryW), L"kernel32.dll");
    reg("regs.FreeLibrary", R32, FN(FreeLibrary), lib);
    reg("regs.LoadLibraryW.missing", PTR, FN(LoadLibraryW), L"abi_no_such.dll");
    reg("regs.GetModuleFileNameW.ok", B32, FN(GetModuleFileNameW), nullptr, wbuf, MAX_PATH);
    reg("regs.GetModuleFileNameW.short", R32, FN(GetModuleFileNameW), nullptr, wbuf, 4);

    /* TLS / FLS */
    uintptr_t ti = reg("regs.TlsAlloc", IGN, FN(TlsAlloc));
    reg("regs.TlsSetValue.ok", R32, FN(TlsSetValue), ti, 0x1234);
    reg("regs.TlsGetValue.ok", RSZ, FN(TlsGetValue), ti);
    reg("regs.TlsFree.ok", R32, FN(TlsFree), ti);
    reg("regs.TlsGetValue.bad", RSZ, FN(TlsGetValue), 0xFFFF);
    reg("regs.TlsFree.bad", R32, FN(TlsFree), 0xFFFF);
    uintptr_t fi = reg("regs.FlsAlloc", IGN, FN(FlsAlloc), nullptr);
    reg("regs.FlsSetValue", R32, FN(FlsSetValue), fi, 0x99);
    reg("regs.FlsGetValue", RSZ, FN(FlsGetValue), fi);
    reg("regs.FlsFree", R32, FN(FlsFree), fi);

    /* user-mode locks */
    static CRITICAL_SECTION cs;
    static SRWLOCK srw;
    static CONDITION_VARIABLE cv;
    reg("regs.InitializeCriticalSection", IGN, FN(InitializeCriticalSection), &cs);
    reg("regs.EnterCriticalSection", IGN, FN(EnterCriticalSection), &cs);
    reg("regs.TryEnterCriticalSection.recursive", R32, FN(TryEnterCriticalSection), &cs);
    reg("regs.LeaveCriticalSection.1", IGN, FN(LeaveCriticalSection), &cs);
    reg("regs.LeaveCriticalSection.2", IGN, FN(LeaveCriticalSection), &cs);
    reg("regs.RtlEnterCriticalSection", R32, ntp("RtlEnterCriticalSection"), &cs);
    reg("regs.RtlLeaveCriticalSection", R32, ntp("RtlLeaveCriticalSection"), &cs);
    reg("regs.DeleteCriticalSection", IGN, FN(DeleteCriticalSection), &cs);
    reg("regs.InitializeCriticalSectionAndSpinCount", R32, FN(InitializeCriticalSectionAndSpinCount), &cs, 4000);
    reg("regs.DeleteCriticalSection.2", IGN, FN(DeleteCriticalSection), &cs);
    reg("regs.InitializeSRWLock", IGN, FN(InitializeSRWLock), &srw);
    reg("regs.AcquireSRWLockExclusive", IGN, FN(AcquireSRWLockExclusive), &srw);
    reg("regs.TryAcquireSRWLockExclusive.held", R8, FN(TryAcquireSRWLockExclusive), &srw);
    reg("regs.InitializeConditionVariable", IGN, FN(InitializeConditionVariable), &cv);
    reg("regs.SleepConditionVariableSRW.timeout", R32, FN(SleepConditionVariableSRW), &cv, &srw, 1, 0);
    reg("regs.ReleaseSRWLockExclusive", IGN, FN(ReleaseSRWLockExclusive), &srw);
    reg("regs.AcquireSRWLockShared", IGN, FN(AcquireSRWLockShared), &srw);
    reg("regs.TryAcquireSRWLockShared.shared", R8, FN(TryAcquireSRWLockShared), &srw);
    reg("regs.ReleaseSRWLockShared.1", IGN, FN(ReleaseSRWLockShared), &srw);
    reg("regs.ReleaseSRWLockShared.2", IGN, FN(ReleaseSRWLockShared), &srw);
    reg("regs.TryAcquireSRWLockExclusive.free", R8, FN(TryAcquireSRWLockExclusive), &srw);
    reg("regs.ReleaseSRWLockExclusive.2", IGN, FN(ReleaseSRWLockExclusive), &srw);
    reg("regs.WakeConditionVariable", IGN, FN(WakeConditionVariable), &cv);
    reg("regs.WakeAllConditionVariable", IGN, FN(WakeAllConditionVariable), &cv);
    static volatile LONG addr = 5;
    static LONG cmpv = 5;
    reg("regs.WaitOnAddress.timeout", R32, k32p("WaitOnAddress"), &addr, &cmpv, 4, 0);
    reg("regs.WakeByAddressSingle", IGN, k32p("WakeByAddressSingle"), &addr);
    alignas(16) static SLIST_HEADER sh;
    alignas(16) static SLIST_ENTRY se1, se2;
    reg("regs.InitializeSListHead", IGN, FN(InitializeSListHead), &sh);
    reg("regs.InterlockedPushEntrySList.1", PTR, FN(InterlockedPushEntrySList), &sh, &se1);
    reg("regs.InterlockedPushEntrySList.2", PTR, FN(InterlockedPushEntrySList), &sh, &se2);
    reg("regs.QueryDepthSList", R16, FN(QueryDepthSList), &sh);
    reg("regs.InterlockedPopEntrySList", PTR, FN(InterlockedPopEntrySList), &sh);
    reg("regs.InterlockedFlushSList", PTR, FN(InterlockedFlushSList), &sh);

    /* kernel objects & waits */
    uintptr_t ev = reg("regs.CreateEventW", PTR, FN(CreateEventW), nullptr, TRUE, FALSE, nullptr);
    reg("regs.WaitForSingleObject.timeout", R32, FN(WaitForSingleObject), ev, 0);
    reg("regs.SetEvent", R32, FN(SetEvent), ev);
    reg("regs.WaitForSingleObject.signaled", R32, FN(WaitForSingleObject), ev, 0);
    reg("regs.WaitForSingleObjectEx.alertable", R32, FN(WaitForSingleObjectEx), ev, 0, TRUE);
    static HANDLE harr[2];
    harr[0] = (HANDLE)ev;
    reg("regs.WaitForMultipleObjects", R32, FN(WaitForMultipleObjects), 1, harr, TRUE, 0);
    reg("regs.ResetEvent", R32, FN(ResetEvent), ev);
    static HANDLE dup;
    reg("regs.DuplicateHandle", R32, FN(DuplicateHandle), cp, ev, cp, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS);
    reg("regs.CloseHandle.dup", R32, FN(CloseHandle), dup);
    reg("regs.CloseHandle.event", R32, FN(CloseHandle), ev);
    reg("regs.WaitForSingleObject.badhandle", R32, FN(WaitForSingleObject), (HANDLE)(uintptr_t)0x1230, 0);
    reg("regs.SetEvent.null", R32, FN(SetEvent), nullptr);
    uintptr_t mx = reg("regs.CreateMutexW", PTR, FN(CreateMutexW), nullptr, TRUE, nullptr);
    reg("regs.ReleaseMutex.ok", R32, FN(ReleaseMutex), mx);
    reg("regs.ReleaseMutex.not_owner", R32, FN(ReleaseMutex), mx);
    reg("regs.CloseHandle.mutex", R32, FN(CloseHandle), mx);
    uintptr_t sem = reg("regs.CreateSemaphoreW", PTR, FN(CreateSemaphoreW), nullptr, 0, 2, nullptr);
    reg("regs.ReleaseSemaphore.ok", R32, FN(ReleaseSemaphore), sem, 1, &dw);
    reg("regs.ReleaseSemaphore.too_many", R32, FN(ReleaseSemaphore), sem, 5, nullptr);
    reg("regs.CloseHandle.semaphore", R32, FN(CloseHandle), sem);
    static HANDLE nev;
    reg("regs.NtCreateEvent", R32, ntp("NtCreateEvent"), &nev, EVENT_ALL_ACCESS, nullptr, 0, FALSE);
    reg("regs.NtWaitForSingleObject.timeout", R32, ntp("NtWaitForSingleObject"), nev, FALSE, &zero_to);
    reg("regs.NtSetEvent", R32, ntp("NtSetEvent"), nev, &dw);
    harr[0] = nev;
    reg("regs.NtWaitForMultipleObjects", R32, ntp("NtWaitForMultipleObjects"), 1, harr, 1, FALSE, &zero_to);
    reg("regs.NtResetEvent", R32, ntp("NtResetEvent"), nev, &dw);
    reg("regs.NtClose.ok", R32, ntp("NtClose"), nev);
    reg("regs.NtClose.bad", R32, ntp("NtClose"), (HANDLE)(uintptr_t)0x1230);
    reg("regs.NtTestAlert", R32, ntp("NtTestAlert"));
    uintptr_t port = reg("regs.CreateIoCompletionPort", PTR, FN(CreateIoCompletionPort), INVALID_HANDLE_VALUE, nullptr, 0, 1);
    reg("regs.PostQueuedCompletionStatus", R32, FN(PostQueuedCompletionStatus), port, 5, 7, nullptr);
    static OVERLAPPED *pov;
    reg("regs.GetQueuedCompletionStatus.ok", R32, FN(GetQueuedCompletionStatus), port, &dw, &up, &pov, 0);
    reg("regs.GetQueuedCompletionStatus.timeout", R32, FN(GetQueuedCompletionStatus), port, &dw, &up, &pov, 0);
    reg("regs.CloseHandle.port", R32, FN(CloseHandle), port);

    /* files */
    std::wstring tf = (base / L"regs.bin").wstring(), missing_dir = (base / L"nosuchdir" / L"x").wstring();
    std::wstring sub = (base / L"sub").wstring(), pattern = (base / L"*").wstring();
    uintptr_t fh = reg("regs.CreateFileW.ok", PTR, FN(CreateFileW), tf.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    reg("regs.WriteFile.ok", R32, FN(WriteFile), fh, "0123456789abcdef", 16, &dw, nullptr);
    reg("regs.FlushFileBuffers", R32, FN(FlushFileBuffers), fh);
    reg("regs.SetFilePointer", R32, FN(SetFilePointer), fh, 0, nullptr, FILE_BEGIN);
    reg("regs.ReadFile.ok", R32, FN(ReadFile), fh, buf, 16, &dw, nullptr);
    reg("regs.ReadFile.eof", R32, FN(ReadFile), fh, buf, 16, &dw, nullptr);
    reg("regs.GetFileSize", R32, FN(GetFileSize), fh, nullptr);
    reg("regs.GetFileSizeEx", R32, FN(GetFileSizeEx), fh, &li);
    reg("regs.GetFileType", R32, FN(GetFileType), fh);
    static BY_HANDLE_FILE_INFORMATION bhfi;
    reg("regs.GetFileInformationByHandle", R32, FN(GetFileInformationByHandle), fh, &bhfi);
    static IO_STATUS_BLOCK iosb;
    static FILE_STANDARD_INFO fsi;
    reg("regs.NtQueryInformationFile", R32, ntp("NtQueryInformationFile"), fh, &iosb, &fsi, sizeof fsi, 5);
    static LARGE_INTEGER off0;
    reg("regs.NtReadFile", R32, ntp("NtReadFile"), fh, nullptr, nullptr, nullptr, &iosb, buf, 4, &off0, nullptr);
    reg("regs.NtWriteFile", R32, ntp("NtWriteFile"), fh, nullptr, nullptr, nullptr, &iosb, "zz", 2, &off0, nullptr);
    reg("regs.NtFlushBuffersFile", R32, ntp("NtFlushBuffersFile"), fh, &iosb);
    reg("regs.SetEndOfFile", R32, FN(SetEndOfFile), fh);
    reg("regs.CloseHandle.file", R32, FN(CloseHandle), fh);
    reg("regs.CreateFileW.missing_dir", PTR, FN(CreateFileW), missing_dir.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    reg("regs.CreateFileW.missing_file", PTR, FN(CreateFileW), tf.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    reg("regs.ReadFile.badhandle", R32, FN(ReadFile), INVALID_HANDLE_VALUE, buf, 1, &dw, nullptr);
    reg("regs.WriteFile.null", R32, FN(WriteFile), nullptr, buf, 1, &dw, nullptr);
    reg("regs.GetFileAttributesW.dir", IGN, FN(GetFileAttributesW), base.c_str());
    reg("regs.GetFileAttributesW.missing", R32, FN(GetFileAttributesW), missing_dir.c_str());
    reg("regs.CreateDirectoryW.ok", R32, FN(CreateDirectoryW), sub.c_str(), nullptr);
    reg("regs.CreateDirectoryW.exists", R32, FN(CreateDirectoryW), sub.c_str(), nullptr);
    static WIN32_FIND_DATAW fd;
    uintptr_t fF = reg("regs.FindFirstFileW", PTR, FN(FindFirstFileW), pattern.c_str(), &fd);
    reg("regs.FindNextFileW", R32, FN(FindNextFileW), fF, &fd);
    reg("regs.FindClose", R32, FN(FindClose), fF);
    reg("regs.FindFirstFileW.missing", PTR, FN(FindFirstFileW), missing_dir.c_str(), &fd);
    reg("regs.RemoveDirectoryW.ok", R32, FN(RemoveDirectoryW), sub.c_str());
    reg("regs.RemoveDirectoryW.missing", R32, FN(RemoveDirectoryW), sub.c_str());
    reg("regs.DeleteFileW.missing", R32, FN(DeleteFileW), tf.c_str());
    reg("regs.GetTempPathW", IGN, FN(GetTempPathW), MAX_PATH, wbuf);
    reg("regs.GetSystemDirectoryW", B32, FN(GetSystemDirectoryW), wbuf, MAX_PATH);
    reg("regs.GetStdHandle", PTR, FN(GetStdHandle), STD_OUTPUT_HANDLE);

    /* process / thread / system info */
    reg("regs.GetLastError", R32, FN(GetLastError));
    reg("regs.SetLastError", IGN, FN(SetLastError), 0x1234);
    reg("regs.RtlGetLastWin32Error", R32, ntp("RtlGetLastWin32Error"));
    reg("regs.RtlSetLastWin32Error", IGN, ntp("RtlSetLastWin32Error"), 0x4321);
    reg("regs.GetCurrentProcessId", IGN, FN(GetCurrentProcessId));
    reg("regs.GetCurrentThreadId", IGN, FN(GetCurrentThreadId));
    reg("regs.GetCurrentProcess", RSZ, FN(GetCurrentProcess));
    reg("regs.GetCurrentThread", RSZ, FN(GetCurrentThread));
    reg("regs.GetCurrentProcessorNumber", IGN, FN(GetCurrentProcessorNumber));
    reg("regs.GetSystemInfo", IGN, FN(GetSystemInfo), &si);
    reg("regs.GetNativeSystemInfo", IGN, FN(GetNativeSystemInfo), &si);
    reg("regs.IsProcessorFeaturePresent.sse2", R32, FN(IsProcessorFeaturePresent), PF_XMMI64_INSTRUCTIONS_AVAILABLE);
    reg("regs.IsDebuggerPresent", R32, FN(IsDebuggerPresent));
    reg("regs.GetPriorityClass", R32, FN(GetPriorityClass), cp);
    reg("regs.GetThreadPriority", R32, FN(GetThreadPriority), ct);
    reg("regs.SetThreadPriority.normal", R32, FN(SetThreadPriority), ct, THREAD_PRIORITY_NORMAL);
    reg("regs.GetExitCodeThread", R32, FN(GetExitCodeThread), ct, &dw);
    uintptr_t op = reg("regs.OpenProcess.self", PTR, FN(OpenProcess), PROCESS_QUERY_LIMITED_INFORMATION, FALSE, GetCurrentProcessId());
    reg("regs.CloseHandle.process", R32, FN(CloseHandle), op);
    reg("regs.OpenProcess.pid0", PTR, FN(OpenProcess), PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);
    reg("regs.GetCommandLineW", PTR, FN(GetCommandLineW));
    reg("regs.GetEnvironmentVariableW.path", B32, FN(GetEnvironmentVariableW), L"PATH", nullptr, 0);
    reg("regs.GetEnvironmentVariableW.missing", R32, FN(GetEnvironmentVariableW), L"ABI_NO_SUCH_VAR", wbuf, MAX_PATH);
    reg("regs.SetEnvironmentVariableW", R32, FN(SetEnvironmentVariableW), L"ABI_ORACLE_T", L"1");
    reg("regs.MultiByteToWideChar.utf8", R32, FN(MultiByteToWideChar), CP_UTF8, 0, "abc", -1, wbuf, 16);
    reg("regs.MultiByteToWideChar.badflags", R32, FN(MultiByteToWideChar), CP_UTF8, MB_PRECOMPOSED, "abc", -1, wbuf, 16);
    reg("regs.WideCharToMultiByte.utf8", R32, FN(WideCharToMultiByte), CP_UTF8, 0, L"abc", -1, buf, 16, nullptr, nullptr);
    reg("regs.lstrlenW", R32, FN(lstrlenW), L"hello");
    reg("regs.CompareStringOrdinal", R32, FN(CompareStringOrdinal), L"a", -1, L"A", -1, TRUE);
    reg("regs.FormatMessageW.file_not_found", R32, FN(FormatMessageW), FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, 2, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), wbuf, MAX_PATH, nullptr);
    reg("regs.OutputDebugStringA", IGN, FN(OutputDebugStringA), "abi_oracle\n");
    static OSVERSIONINFOEXW ovi;
    ovi.dwOSVersionInfoSize = sizeof ovi;
    reg("regs.RtlGetVersion", R32, ntp("RtlGetVersion"), &ovi);
    reg("regs.RtlNtStatusToDosError", R32, ntp("RtlNtStatusToDosError"), 0xC0000034);
    static void *frames[4];
    reg("regs.RtlCaptureStackBackTrace", R16, ntp("RtlCaptureStackBackTrace"), 0, 4, frames, nullptr);
    static UNICODE_STRING us;
    reg("regs.RtlInitUnicodeString", IGN, ntp("RtlInitUnicodeString"), &us, L"abc");
    reg("regs.RtlCompareMemory", RSZ, ntp("RtlCompareMemory"), "abcdefgh", "abcdXfgh", 8);
    static SYSTEM_BASIC_INFORMATION sbi;
    static ULONG ql;
    reg("regs.NtQuerySystemInformation.basic", R32, ntp("NtQuerySystemInformation"), 0, &sbi, sizeof sbi, &ql);
    reg("regs.NtQuerySystemInformation.short", R32, ntp("NtQuerySystemInformation"), 0, &sbi, 1, &ql);
    static PROCESS_BASIC_INFORMATION pbi;
    reg("regs.NtQueryInformationProcess.basic", R32, ntp("NtQueryInformationProcess"), cp, 0, &pbi, sizeof pbi, &ql);
    reg("regs.NtQueryInformationProcess.short", R32, ntp("NtQueryInformationProcess"), cp, 0, &pbi, 1, &ql);
    static char tbi[64];
    reg("regs.NtQueryInformationThread.basic", R32, ntp("NtQueryInformationThread"), ct, 0, tbi, (ULONG)(sizeof(void *) == 8 ? 48 : 28), &ql);
    static HANDLE ndup;
    reg("regs.NtDuplicateObject", R32, ntp("NtDuplicateObject"), cp, cp, cp, &ndup, 0, 0, DUPLICATE_SAME_ACCESS);
    reg("regs.NtClose.dup", R32, ntp("NtClose"), ndup);
    static HKEY hk;
    reg("regs.RegOpenKeyExW.ok", R32, FN(RegOpenKeyExW), HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0, KEY_READ, &hk);
    static DWORD vt, vl = sizeof wbuf;
    reg("regs.RegQueryValueExW", R32, FN(RegQueryValueExW), hk, L"CurrentBuildNumber", nullptr, &vt, wbuf, &vl);
    reg("regs.RegCloseKey", R32, FN(RegCloseKey), hk);
    reg("regs.RegOpenKeyExW.missing", R32, FN(RegOpenKeyExW), HKEY_LOCAL_MACHINE, L"SOFTWARE\\AbiOracleNoSuchKey", 0, KEY_READ, &hk);

    /* user32 */
    static MSG msg;
    reg("regs.PeekMessageW.empty", R32, FN(PeekMessageW), &msg, nullptr, 0, 0, PM_REMOVE);
    reg("regs.PostThreadMessageW", R32, FN(PostThreadMessageW), GetCurrentThreadId(), WM_USER + 1, 1, 2);
    reg("regs.GetQueueStatus", IGN, FN(GetQueueStatus), QS_ALLINPUT);
    reg("regs.PeekMessageW.posted", R32, FN(PeekMessageW), &msg, nullptr, 0, 0, PM_REMOVE);
    reg("regs.MsgWaitForMultipleObjectsEx.timeout", R32, FN(MsgWaitForMultipleObjectsEx), 0, nullptr, 0, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
    reg("regs.GetDesktopWindow", PTR, FN(GetDesktopWindow));
    reg("regs.GetSystemMetrics", IGN, FN(GetSystemMetrics), SM_CXSCREEN);
    reg("regs.GetKeyState", IGN, FN(GetKeyState), VK_SHIFT);
    reg("regs.GetAsyncKeyState", IGN, FN(GetAsyncKeyState), VK_SHIFT);
    reg("regs.IsWindow.null", R32, FN(IsWindow), nullptr);

#ifdef _WIN64
    /* ucrtbase (cdecl == the x64 convention); double args travel in xmm0-3 */
    static char a1[4096], a2[4096];
    reg("regs.crt.memcpy", PTR, FN(memcpy), a1, a2, sizeof a1);
    reg("regs.crt.memmove", PTR, FN(memmove), a1 + 1, a1, 4000);
    reg("regs.crt.memset", PTR, FN(memset), a1, 0x5A, sizeof a1);
    reg("regs.crt.memcmp", R32, FN(memcmp), a1, a1, sizeof a1);
    reg("regs.crt.strlen", RSZ, FN(strlen), "hello");
    reg("regs.crt.wcslen", RSZ, FN(wcslen), L"hello");
    reg("regs.crt.strcmp", R32, FN(strcmp), "abc", "abc");
    reg("regs.crt.strncmp", R32, FN(strncmp), "abcd", "abce", 3);
    p = reg("regs.crt.malloc", PTR, FN(malloc), 100);
    p = reg("regs.crt.realloc", PTR, FN(realloc), p, 1000);
    reg("regs.crt.free", IGN, FN(free), p);
    p = reg("regs.crt.calloc", PTR, FN(calloc), 10, 10);
    reg("regs.crt.free.2", IGN, FN(free), p);
    reg("regs.crt.snprintf", R32, FN(snprintf), buf, 64, "%d %s", 5, "x");
    reg("regs.crt.strtol", R32, FN(strtol), "123", nullptr, 10);
    reg("regs.crt.strtod", IGN, FN(strtod), "1.5", nullptr);
    reg("regs.crt.pow", IGN, FT(double (*)(double, double), pow), dbits(2.0), dbits(10.0));
    reg("regs.crt.exp", IGN, FT(double (*)(double), exp), dbits(1.0));
    reg("regs.crt.log", IGN, FT(double (*)(double), log), dbits(10.0));
    reg("regs.crt.sin", IGN, FT(double (*)(double), sin), dbits(1e22));
    reg("regs.crt.atan2", IGN, FT(double (*)(double, double), atan2), dbits(1.0), dbits(-1.0));
    reg("regs.crt.sqrt", IGN, FT(double (*)(double), sqrt), dbits(2.0));
    reg("regs.crt._errno", PTR, FN(_errno));
    reg("regs.crt.getenv", PTR, FN(getenv), "PATH");
#endif

    /* callbacks invoked by Windows: entry alignment through abi_cb_thunk (and regs on the way) */
    WNDCLASSEXW tc = {};
    tc.cbSize = sizeof tc;
    tc.lpfnWndProc = DefWindowProcW;
    tc.hInstance = GetModuleHandleW(nullptr);
    tc.lpszClassName = L"AbiOracleTop";
    RegisterClassExW(&tc);
    HWND top = CreateWindowExW(WS_EX_TOOLWINDOW, L"AbiOracleTop", L"", WS_POPUP, 0, 0, 1, 1, nullptr, nullptr, tc.hInstance, nullptr);
    cb_begin((void *)&cb_enumwin);
    reg("regs.EnumWindows", R32, FN(EnumWindows), thunk_as<WNDENUMPROC>(), 0);
    cb_end("cb.EnumWindows");
    DestroyWindow(top);
    UnregisterClassW(L"AbiOracleTop", tc.hInstance);

    cb_begin((void *)&cb_qsort);
    static int qa[8] = {5, 3, 7, 1, 8, 2, 6, 4};
#ifdef _WIN64
    reg("regs.crt.qsort", IGN, FN(qsort), qa, 8, sizeof qa[0], thunk_as<int(__cdecl *)(const void *, const void *)>());
#else
    qsort(qa, 8, sizeof qa[0], thunk_as<int(__cdecl *)(const void *, const void *)>());
#endif
    cb_end("cb.qsort");

    cb_begin((void *)&cb_apc);
    reg("regs.QueueUserAPC", B32, FN(QueueUserAPC), thunk_as<PAPCFUNC>(), ct, 0);
    reg("regs.SleepEx.apc", R32, FN(SleepEx), 0, TRUE);
    cb_end("cb.QueueUserAPC");

    cb_begin((void *)&cb_veh);
    uintptr_t veh = reg("regs.AddVectoredExceptionHandler", PTR, FN(AddVectoredExceptionHandler), 1, thunk_as<PVECTORED_EXCEPTION_HANDLER>());
    reg("regs.RaiseException.veh_continue", IGN, FN(RaiseException), 0xE0AB00EE, 0, 0, nullptr);
    reg("regs.RemoveVectoredExceptionHandler", R32, FN(RemoveVectoredExceptionHandler), veh);
    cb_end("cb.VectoredExceptionHandler");

    cb_begin((void *)&cb_fls);
    fi = reg("regs.FlsAlloc.callback", IGN, FN(FlsAlloc), thunk_as<PFLS_CALLBACK_FUNCTION>());
    FlsSetValue((DWORD)fi, (void *)1);
    reg("regs.FlsFree.callback", R32, FN(FlsFree), fi);
    cb_end("cb.FlsAlloc");

    cb_begin((void *)&cb_tpwork);
    uintptr_t w = reg("regs.CreateThreadpoolWork", PTR, FN(CreateThreadpoolWork), thunk_as<PTP_WORK_CALLBACK>(), nullptr, nullptr);
    reg("regs.SubmitThreadpoolWork", IGN, FN(SubmitThreadpoolWork), w);
    reg("regs.WaitForThreadpoolWorkCallbacks", IGN, FN(WaitForThreadpoolWorkCallbacks), w, FALSE);
    reg("regs.CloseThreadpoolWork", IGN, FN(CloseThreadpoolWork), w);
    cb_end("cb.SubmitThreadpoolWork");

    cb_begin((void *)&cb_tpsimple);
    reg("regs.TrySubmitThreadpoolCallback", R32, FN(TrySubmitThreadpoolCallback), thunk_as<PTP_SIMPLE_CALLBACK>(), nullptr, nullptr);
    WaitForSingleObject(g_cb_evt, 5000); /* set inside the handler: the thunk is done */
    cb_end("cb.TrySubmitThreadpoolCallback");

    cb_begin((void *)&cb_wait);
    HANDLE sig = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    static HANDLE wh;
    reg("regs.RegisterWaitForSingleObject", R32, FN(RegisterWaitForSingleObject), &wh, sig, thunk_as<WAITORTIMERCALLBACK>(), nullptr, INFINITE, WT_EXECUTEONLYONCE);
    WaitForSingleObject(g_cb_evt, 5000);
    reg("regs.UnregisterWaitEx.blocking", R32, FN(UnregisterWaitEx), wh, INVALID_HANDLE_VALUE);
    CloseHandle(sig);
    cb_end("cb.RegisterWaitForSingleObject");

    cb_begin((void *)&cb_thread);
    uintptr_t th = reg("regs.CreateThread", PTR, FN(CreateThread), nullptr, 0, thunk_as<LPTHREAD_START_ROUTINE>(), nullptr, 0, &dw);
    reg("regs.WaitForSingleObject.thread", R32, FN(WaitForSingleObject), th, 5000);
    reg("regs.GetExitCodeThread.done", R32, FN(GetExitCodeThread), th, &dw2);
    reg("regs.CloseHandle.thread", R32, FN(CloseHandle), th);
    cb_end("cb.CreateThread");

    cb_begin((void *)&cb_beginthread);
    unsigned btid = 0;
    HANDLE bth = (HANDLE)_beginthreadex(nullptr, 0, thunk_as<_beginthreadex_proc_type>(), nullptr, 0, &btid);
    if (bth) {
        WaitForSingleObject(bth, 5000);
        CloseHandle(bth);
    }
    cb_end("cb._beginthreadex");

    cb_begin((void *)&cb_initonce);
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    reg("regs.InitOnceExecuteOnce", R32, FN(InitOnceExecuteOnce), &once, thunk_as<PINIT_ONCE_FN>(), nullptr, nullptr);
    cb_end("cb.InitOnceExecuteOnce");

    cb_begin((void *)&cb_wndproc);
    static WNDCLASSEXW wc;
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = thunk_as<WNDPROC>();
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = L"AbiOracleWnd";
    reg("regs.RegisterClassExW", B16, FN(RegisterClassExW), &wc);
    uintptr_t hwnd = reg("regs.CreateWindowExW.message_only", PTR, FN(CreateWindowExW), 0, L"AbiOracleWnd", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, nullptr, wc.hInstance, nullptr);
    reg("regs.SendMessageW", RSZ, FN(SendMessageW), hwnd, WM_USER + 7, 1, 2);
    reg("regs.DestroyWindow", R32, FN(DestroyWindow), hwnd);
    reg("regs.UnregisterClassW", R32, FN(UnregisterClassW), L"AbiOracleWnd", wc.hInstance);
    cb_end("cb.WNDPROC");
    abi_cb_target = nullptr;
    CloseHandle(g_cb_evt);
}

/* ------------------------------------------------------------------ child cases */

static int g_trace_dummy;
NOINLINE static void noexcept_thrower(void) noexcept { throw_int(1); }
NOINLINE static void rethrow_none(void) { throw; }
NOINLINE static void gs_victim(const char *src, size_t n)
{
    char b[16];
    memcpy(b, src, n);
    g_sink = b[3];
}
NOINLINE static int recurse(int n)
{
    volatile char b[1024];
    b[0] = (char)n;
    return recurse(n + 1) + b[0];
}
static void exe_atexit_a(void) { abi_dll_trace_add('a'); }
static int exe_onexit_b(void) { abi_dll_trace_add('b'); return 0; }
static void exe_atexit_c(void) { abi_dll_trace_add('c'); }
static void exe_quick_q(void) { abi_dll_trace_add('q'); }
static void exe_quick_r(void) { abi_dll_trace_add('r'); }
struct ExeStatic {
    ~ExeStatic() { abi_dll_trace_add('S'); }
};

static int child_case(const char *n)
{
    if (!strcmp(n, "noexcept_term"))
        noexcept_thrower();
    else if (!strcmp(n, "empty_rethrow"))
        rethrow_none();
    else if (!strcmp(n, "uncaught"))
        throw_int(3);
    else if (!strcmp(n, "abort"))
        abort();
    else if (!strcmp(n, "gs_smash")) {
        char big[64];
        memset(big, 'A', sizeof big);
        volatile size_t len = sizeof big;
        gs_victim(big, len);
    } else if (!strcmp(n, "invparam")) {
        FILE *f = fopen(nullptr, "r");
        g_trace_dummy = f != nullptr;
    } else if (!strcmp(n, "stack_overflow"))
        g_sink = recurse(0);
    else if (!strcmp(n, "av_unhandled"))
        *(volatile int *)(uintptr_t)0x10 = 1;
    else if (!strcmp(n, "atexit")) {
        atexit(exe_atexit_a);
        _onexit(exe_onexit_b);
        abi_dll_atexit_record();
        static ExeStatic s;
        (void)s;
        atexit(exe_atexit_c);
        out_char('M');
        return 0;
    } else if (!strcmp(n, "quick_exit")) {
        abi_dll_atexit_record();
        at_quick_exit(exe_quick_q);
        at_quick_exit(exe_quick_r);
        atexit(exe_atexit_a);
        out_char('M');
        quick_exit(7);
    } else
        return 99;
    out_char('!'); /* reached only when the fault did not end the process */
    return 98;
}

static void run_child(const char *key, const char *name)
{
    wchar_t exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" --case %hs", exe, name);
    SECURITY_ATTRIBUTES sa = {sizeof sa, nullptr, TRUE};
    HANDLE rd, wr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) {
        row(key, "SKIP:pipe", "-", fmt("%lu", GetLastError()).c_str(), "");
        return;
    }
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = {};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wr;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi = {};
    BOOL ok = CreateProcessW(exe, cmd, nullptr, nullptr, TRUE, 0, nullptr, nullptr, &si, &pi);
    CloseHandle(wr);
    if (!ok) {
        row(key, "SKIP:spawn", "-", fmt("%lu", GetLastError()).c_str(), "");
        CloseHandle(rd);
        return;
    }
    DWORD w = WaitForSingleObject(pi.hProcess, 20000);
    if (w != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 0xDEAD);
        WaitForSingleObject(pi.hProcess, 5000); /* termination is async: wait so the exit code is 0xDEAD, not STILL_ACTIVE */
    }
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    std::string out;
    char b[256];
    DWORD n, avail = 0;
    while (out.size() < 64 && PeekNamedPipe(rd, nullptr, 0, nullptr, &avail, nullptr) && avail && ReadFile(rd, b, sizeof b, &n, nullptr) && n)
        out.append(b, n);
    out.resize(out.size() < 64 ? out.size() : 64); /* traces are short; drop crash-handler chatter */
    CloseHandle(rd);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    row(key, w == WAIT_OBJECT_0 ? "OK" : "TIMEOUT", fmt("0x%08lx", code), "-", out);
}

/* ------------------------------------------------------------------ main */

int main(int argc, char **argv)
{
    /* Before the child dispatch: __fastfail goes straight to WER and skips SetErrorMode. */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    typedef HRESULT(WINAPI * wsf_t)(DWORD);
    if (wsf_t wsf = (wsf_t)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WerSetFlags"))
        wsf(0x00000020 /* WER_FAULT_REPORTING_NO_UI */);
    if (argc >= 3 && !strcmp(argv[1], "--case"))
        return child_case(argv[2]);

    _set_invalid_parameter_handler(inv_param_noop);
    setvbuf(stdout, nullptr, _IONBF, 0);

    typedef LONG(WINAPI * rgv_t)(OSVERSIONINFOEXW *);
    rgv_t rgv = (rgv_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    OSVERSIONINFOEXW ox = {};
    ox.dwOSVersionInfoSize = sizeof ox;
    if (rgv)
        rgv(&ox);
    BOOL wow = FALSE;
    IsWow64Process(GetCurrentProcess(), &wow);
#ifdef _DLL
    const char *flavor = "md";
#else
    const char *flavor = "mt";
#endif
    printf("#oracle v2 suite=abi arch=%s flavor=%s os=%lu.%lu.%lu product=%u wow64=%d seed=0\n",
           sizeof(void *) == 8 ? "x64" : "x86", flavor, ox.dwMajorVersion, ox.dwMinorVersion,
           ox.dwBuildNumber, (unsigned)ox.wProductType, (int)wow);

    std::error_code ec;
    fs::path base = fs::temp_directory_path(ec) / ("abi_oracle_" + std::to_string(GetCurrentProcessId()));
    fs::create_directories(base, ec);

    /* a throwing STL call must not end the run: report it and go on with the next section */
    auto guard = [](const char *key, auto body) {
        try {
            body();
        } catch (std::exception &e) {
            row(key, "EXC:cpp", "-", "-", e.what());
        } catch (...) {
            row(key, "EXC:cpp", "-", "-", "");
        }
    };
    guard("eh.section", [] { eh_section(); });
    guard("seh.section", [] { seh_section(); });
    guard("crt.section", [] { crt_section(); });
    guard("stl.section", [&] { stl_section(base); });
    guard("regs.section", [&] { regs_section(base); });

    run_child("eh.child.noexcept_term", "noexcept_term");
    run_child("eh.child.empty_rethrow", "empty_rethrow");
    run_child("eh.child.uncaught", "uncaught");
    run_child("crt.child.abort", "abort");
    run_child("crt.child.gs_smash", "gs_smash");
    run_child("crt.child.invparam", "invparam");
    run_child("crt.child.atexit_order", "atexit");
    run_child("crt.child.quick_exit", "quick_exit");
    run_child("seh.child.stack_overflow", "stack_overflow");
    run_child("seh.child.av_unhandled", "av_unhandled");
    run_child("crt.child.unknown_case", "no_such_case");

    fs::remove_all(base, ec);
    printf("#end\n");
    return 0;
}
