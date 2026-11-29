/* Titania's builtin msvcp140.dll (src/msvcp*.cpp), called the way MSVC-compiled programs call it: built
 * by clang for x86_64-pc-windows-msvc, so decorated names, member-function ABI (this in rcx, hidden
 * return pointers), by-value structures and catching the thrown exceptions all come from the compiler.
 * The STL classes are declared here with the layouts of Microsoft's headers. No CRT: imports
 * msvcp140.dll, vcruntime140.dll, msvcrt.dll and kernel32.dll directly. */
typedef unsigned long long size_t;
typedef long long ptrdiff_t;
typedef unsigned long long uintptr_t;
extern "C" {
int __cdecl printf(const char *, ...);
int __cdecl strcmp(const char *, const char *);
size_t __cdecl strlen(const char *);
int __cdecl memcmp(const void *, const void *, size_t);
void *__cdecl memset(void *, int, size_t);
void *__cdecl memcpy(void *, const void *, size_t);
char *__cdecl strstr(const char *, const char *);
void __cdecl free(void *);
void *__cdecl malloc(size_t);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) void *__stdcall GetModuleHandleA(const char *);
__declspec(dllimport) unsigned long __stdcall GetModuleFileNameA(void *, char *, unsigned long);
__declspec(dllimport) unsigned long __stdcall GetCurrentThreadId(void);
__declspec(dllimport) void __stdcall Sleep(unsigned long);
__declspec(dllimport) void *__stdcall CreateEventA(void *, int, int, const char *);
__declspec(dllimport) int __stdcall SetEvent(void *);
__declspec(dllimport) unsigned long __stdcall WaitForSingleObject(void *, unsigned long);
__declspec(dllimport) int __stdcall CloseHandle(void *);
__declspec(dllimport) void __stdcall GetSystemTimeAsFileTime(unsigned long long *);
__declspec(dllimport) int __stdcall QueryPerformanceFrequency(long long *);
__declspec(dllimport) void __stdcall WakeConditionVariable(void *);
__declspec(dllimport) unsigned long __stdcall FormatMessageA(unsigned long, const void *, unsigned long, unsigned long, char *, unsigned long, void *);
int _fltused = 0;
}

/* ---- vcruntime140 pieces of <exception>/<typeinfo> ---- */
struct __std_exception_data { const char *_What; bool _DoFree; };
extern "C" __declspec(dllimport) void __cdecl __std_exception_copy(const __std_exception_data *, __std_exception_data *);
extern "C" __declspec(dllimport) void __cdecl __std_exception_destroy(__std_exception_data *);
extern "C" __declspec(dllimport) int __cdecl __std_type_info_compare(const void *, const void *);
extern "C" __declspec(dllimport) const char *__cdecl __std_type_info_name(void *, void *);
extern "C" const void *type_info_vftable[2] __asm__("??_7type_info@@6B@") = { 0, 0 };
alignas(16) static char type_info_root[16];          /* __type_info_root_node: an SLIST_HEADER */
class type_info {
public:
    virtual ~type_info();
    bool operator==(const type_info &o) const { return __std_type_info_compare(&data, &o.data) == 0; }
    const char *name() const { return __std_type_info_name(&data, type_info_root); }
private:
    mutable void *data; char mangled[1];
};
void *operator new(size_t n) { return malloc(n); }
void operator delete(void *p) noexcept { free(p); }
void operator delete(void *p, size_t) noexcept { free(p); }

static void test_locks();
static void test_chores();
namespace std {
using ::type_info;
class exception {
public:
    exception() noexcept : _Data() {}
    explicit exception(const char *m) noexcept : _Data() { __std_exception_data d = { m, true }; __std_exception_copy(&d, &_Data); }
    exception(const exception &o) noexcept : _Data() { __std_exception_copy(&o._Data, &_Data); }
    virtual ~exception() noexcept { __std_exception_destroy(&_Data); }
    virtual const char *what() const { return _Data._What ? _Data._What : "Unknown exception"; }
private:
    __std_exception_data _Data;
};
class bad_alloc : public exception { public: bad_alloc(const bad_alloc &) = default; };
class bad_exception : public exception { public: bad_exception(const bad_exception &) = default; };
class bad_function_call : public exception { public: bad_function_call(const bad_function_call &) = default; };
class logic_error : public exception { public: explicit logic_error(const char *m) : exception(m) {} };
class length_error : public logic_error { public: using logic_error::logic_error; };
class out_of_range : public logic_error { public: using logic_error::logic_error; };
class invalid_argument : public logic_error { public: using logic_error::logic_error; };
class runtime_error : public exception { public: explicit runtime_error(const char *m) : exception(m) {} };
class overflow_error : public runtime_error { public: using runtime_error::runtime_error; };
namespace regex_constants { enum error_type { error_collate, error_ctype, error_escape, error_backref, error_brack }; }
class regex_error : public runtime_error {
public:
    regex_constants::error_type code() const { return _Err; }
private:
    regex_constants::error_type _Err;
};

/* MSVC's std::string (release layout) */
struct string {
    union { char _Buf[16]; char *_Ptr; };
    size_t _Mysize, _Myres;
    string() : _Mysize(0), _Myres(15) { _Buf[0] = 0; }
    string(const string &) = delete;
    ~string() { if (_Myres > 15) { char *p = _Ptr; if (_Myres + 1 >= 4096) p = ((char **)p)[-1]; free(p); } }
    const char *c_str() const { return _Myres > 15 ? _Ptr : _Buf; }
};
class error_condition;
class error_code;
class error_category {
public:
    virtual ~error_category() noexcept {}
    virtual const char *name() const noexcept = 0;
    virtual string message(int) const = 0;
    virtual error_condition default_error_condition(int) const noexcept;
    virtual bool equivalent(int, const error_condition &) const noexcept;
    virtual bool equivalent(const error_code &, int) const noexcept;
    bool operator==(const error_category &o) const { return _Addr == o._Addr; }
protected:
    uintptr_t _Addr;
};
class error_code {
public:
    error_code(int v, const error_category &c) : _Myval(v), _Mycat(&c) {}
    int value() const { return _Myval; }
    const error_category &category() const { return *_Mycat; }
private:
    int _Myval; const error_category *_Mycat;
};
class error_condition {
public:
    error_condition(int v, const error_category &c) : _Myval(v), _Mycat(&c) {}
    int value() const { return _Myval; }
    const error_category &category() const { return *_Mycat; }
private:
    int _Myval; const error_category *_Mycat;
};
class _System_error : public runtime_error {
public:
    const error_code &code() const { return _Mycode; }
protected:
    error_code _Mycode;
};
class system_error : public _System_error {};
class future_error : public logic_error {
public:
    const error_code &code() const { return _Mycode; }
private:
    error_code _Mycode;
};

/* the exports under test */
[[noreturn]] __declspec(dllimport) void __cdecl _Xbad_alloc();
[[noreturn]] __declspec(dllimport) void __cdecl _Xlength_error(const char *);
[[noreturn]] __declspec(dllimport) void __cdecl _Xout_of_range(const char *);
[[noreturn]] __declspec(dllimport) void __cdecl _Xinvalid_argument(const char *);
[[noreturn]] __declspec(dllimport) void __cdecl _Xruntime_error(const char *);
[[noreturn]] __declspec(dllimport) void __cdecl _Xoverflow_error(const char *);
[[noreturn]] __declspec(dllimport) void __cdecl _Xbad_function_call();
[[noreturn]] __declspec(dllimport) void __cdecl _Xregex_error(regex_constants::error_type);
[[noreturn]] __declspec(dllimport) void __cdecl _Throw_Cpp_error(int);
[[noreturn]] __declspec(dllimport) void __cdecl _Throw_C_error(int);
[[noreturn]] __declspec(dllimport) void __cdecl _Throw_future_error(const error_code &);
__declspec(dllimport) const char *__cdecl _Syserror_map(int);
__declspec(dllimport) int __cdecl _Winerror_map(int);
__declspec(dllimport) unsigned long __cdecl _Winerror_message(unsigned long, char *, unsigned long);
__declspec(dllimport) bool __cdecl uncaught_exception();
__declspec(dllimport) int __cdecl uncaught_exceptions();
struct once_flag { void *_Opaque; };
__declspec(dllimport) int __cdecl _Execute_once(once_flag &, int (__stdcall *)(void *, void *, void **), void *);
__declspec(dllimport) unsigned int __cdecl _Random_device();
class _Lockit {
public:
    __declspec(dllimport) explicit _Lockit(int);
    __declspec(dllimport) _Lockit();
    __declspec(dllimport) ~_Lockit();
    __declspec(dllimport) static void __cdecl _Lockit_ctor(int);
    __declspec(dllimport) static void __cdecl _Lockit_dtor(int);
    int type() const { return _Locktype; }
private:
    friend void ::test_locks();
    __declspec(dllimport) static void __cdecl _Lockit_ctor(_Lockit *);
    __declspec(dllimport) static void __cdecl _Lockit_ctor(_Lockit *, int);
    __declspec(dllimport) static void __cdecl _Lockit_dtor(_Lockit *);
    int _Locktype;
};
class _Init_locks {
public:
    __declspec(dllimport) _Init_locks();
    __declspec(dllimport) ~_Init_locks();
    __declspec(dllimport) _Init_locks &operator=(const _Init_locks &);
private:
    friend void ::test_locks();
    __declspec(dllimport) static void __cdecl _Init_locks_ctor(_Init_locks *);
    __declspec(dllimport) static void __cdecl _Init_locks_dtor(_Init_locks *);
};
class exception_ptr { public: void *_Data1, *_Data2; };
[[noreturn]] __declspec(dllimport) void __cdecl _Rethrow_future_exception(exception_ptr);
} // namespace std
__declspec(dllimport) void __cdecl __ExceptionPtrCreate(void *);
__declspec(dllimport) void __cdecl __ExceptionPtrDestroy(void *);
__declspec(dllimport) void __cdecl __ExceptionPtrCopy(void *, const void *);
__declspec(dllimport) void __cdecl __ExceptionPtrAssign(void *, const void *);
__declspec(dllimport) bool __cdecl __ExceptionPtrCompare(const void *, const void *);
__declspec(dllimport) bool __cdecl __ExceptionPtrToBool(const void *);
__declspec(dllimport) void __cdecl __ExceptionPtrSwap(void *, void *);
__declspec(dllimport) void __cdecl __ExceptionPtrCurrentException(void *);
[[noreturn]] __declspec(dllimport) void __cdecl __ExceptionPtrRethrow(const void *);
__declspec(dllimport) void __cdecl __ExceptionPtrCopyException(void *, const void *, const void *);

namespace Concurrency {
class task_continuation_context {
public:
    void *_M_context; unsigned _M_type;
private:
    friend void ::test_chores();
    __declspec(dllimport) task_continuation_context();
};
namespace details {
struct _Threadpool_chore { void *_M_work; void (__cdecl *_M_callback)(void *); void *_M_data; };
__declspec(dllimport) int __cdecl _Schedule_chore(_Threadpool_chore *);
__declspec(dllimport) int __cdecl _Reschedule_chore(const _Threadpool_chore *);
__declspec(dllimport) void __cdecl _Release_chore(_Threadpool_chore *);
namespace platform {
__declspec(dllimport) long __cdecl GetCurrentThreadId();
__declspec(dllimport) unsigned int __cdecl GetNextAsyncId();
__declspec(dllimport) size_t __cdecl CaptureCallstack(void **, size_t, size_t);
}
struct _Task_impl_base { __declspec(dllimport) static bool __cdecl _IsNonBlockingThread(); };
class _TaskEventLogger {
public:
    __declspec(dllimport) void _LogCancelTask();
    __declspec(dllimport) void _LogScheduleTask(bool);
    __declspec(dllimport) void _LogTaskCompleted();
    __declspec(dllimport) void _LogTaskExecutionCompleted();
    __declspec(dllimport) void _LogWorkItemCompleted();
    __declspec(dllimport) void _LogWorkItemStarted();
    void *_M_task; bool _M_scheduled, _M_taskPostEventStarted;
};
class _ExceptionHolder {
public:
    void *data[8];
private:
    friend void ::test_chores();
    __declspec(dllimport) void ReportUnhandledError();
};
} }

/* the C threads layer */
struct xtime { long long sec; long nsec; };
struct _Thrd_t { void *_Hnd; unsigned _Id; };
struct Mtx { int type; void *unused; void *srw; char rest[48]; long thread_id; int count; };
struct Cnd { void *unused; void *cv; char rest[56]; };
static_assert(sizeof(Mtx) == 80 && sizeof(Cnd) == 72, "STL layouts");
extern "C" {
__declspec(dllimport) int __cdecl xtime_get(xtime *, int);
__declspec(dllimport) long long __cdecl _Xtime_get_ticks();
__declspec(dllimport) long __cdecl _Xtime_diff_to_millis2(const xtime *, const xtime *);
__declspec(dllimport) long __cdecl _Xtime_diff_to_millis(const xtime *);
__declspec(dllimport) long long __cdecl _Query_perf_counter();
__declspec(dllimport) long long __cdecl _Query_perf_frequency();
__declspec(dllimport) void __cdecl _Mtx_init_in_situ(Mtx *, int);
__declspec(dllimport) int __cdecl _Mtx_init(Mtx **, int);
__declspec(dllimport) void __cdecl _Mtx_destroy(Mtx *);
__declspec(dllimport) void __cdecl _Mtx_destroy_in_situ(Mtx *);
__declspec(dllimport) int __cdecl _Mtx_lock(Mtx *);
__declspec(dllimport) int __cdecl _Mtx_trylock(Mtx *);
__declspec(dllimport) int __cdecl _Mtx_timedlock(Mtx *, const xtime *);
__declspec(dllimport) int __cdecl _Mtx_unlock(Mtx *);
__declspec(dllimport) int __cdecl _Mtx_current_owns(Mtx *);
__declspec(dllimport) void *__cdecl _Mtx_getconcrtcs(Mtx *);
__declspec(dllimport) void __cdecl _Mtx_clear_owner(Mtx *);
__declspec(dllimport) void __cdecl _Mtx_reset_owner(Mtx *);
__declspec(dllimport) int __cdecl _Cnd_init(Cnd **);
__declspec(dllimport) void __cdecl _Cnd_init_in_situ(Cnd *);
__declspec(dllimport) void __cdecl _Cnd_destroy(Cnd *);
__declspec(dllimport) void __cdecl _Cnd_destroy_in_situ(Cnd *);
__declspec(dllimport) int __cdecl _Cnd_wait(Cnd *, Mtx *);
__declspec(dllimport) int __cdecl _Cnd_timedwait(Cnd *, Mtx *, const xtime *);
__declspec(dllimport) int __cdecl _Cnd_signal(Cnd *);
__declspec(dllimport) int __cdecl _Cnd_broadcast(Cnd *);
__declspec(dllimport) void __cdecl _Cnd_register_at_thread_exit(Cnd *, Mtx *, int *);
__declspec(dllimport) void __cdecl _Cnd_unregister_at_thread_exit(Mtx *);
__declspec(dllimport) void __cdecl _Cnd_do_broadcast_at_thread_exit();
__declspec(dllimport) int __cdecl _Thrd_create(_Thrd_t *, int (__cdecl *)(void *), void *);
__declspec(dllimport) int __cdecl _Thrd_start(_Thrd_t *, unsigned (__stdcall *)(void *), void *);
__declspec(dllimport) int __cdecl _Thrd_join(_Thrd_t, int *);
__declspec(dllimport) int __cdecl _Thrd_detach(_Thrd_t);
__declspec(dllimport) _Thrd_t __cdecl _Thrd_current();
__declspec(dllimport) int __cdecl _Thrd_equal(_Thrd_t, _Thrd_t);
__declspec(dllimport) unsigned __cdecl _Thrd_id();
__declspec(dllimport) void __cdecl _Thrd_sleep(const xtime *);
__declspec(dllimport) void __cdecl _Thrd_yield();
__declspec(dllimport) unsigned __cdecl _Thrd_hardware_concurrency();
[[noreturn]] __declspec(dllimport) void __cdecl _Thrd_exit(int);
/* <ymath.h> */
union _Dconst { unsigned short _Word[8]; float _Float; double _Double; long double _Long_double; };
__declspec(dllimport) extern const _Dconst _Inf, _Nan, _Snan, _Denorm, _Hugeval, _FInf, _FNan, _FDenorm, _LInf;
__declspec(dllimport) short __cdecl _Dtest(double *);
__declspec(dllimport) short __cdecl _FDtest(float *);
__declspec(dllimport) short __cdecl _LDtest(long double *);
__declspec(dllimport) short __cdecl _FExp(float *, float, short);
__declspec(dllimport) short __cdecl _LExp(long double *, long double, short);
__declspec(dllimport) float __cdecl _FCosh(float, float);
__declspec(dllimport) long double __cdecl _LCosh(long double, long double);
__declspec(dllimport) long double __cdecl _LSinh(long double, long double);
__declspec(dllimport) float __cdecl _Stof(const char *, char **, long);
__declspec(dllimport) long double __cdecl _Stold(const char *, char **, long);
__declspec(dllimport) long double __cdecl _Stoldx(const char *, char **, long, int *);
__declspec(dllimport) unsigned long __cdecl _Stoul(const char *, char **, int);
__declspec(dllimport) long long __cdecl _Stoll(const char *, char **, int);
__declspec(dllimport) unsigned long long __cdecl _Stoullx(const char *, char **, int, int *);
__declspec(dllimport) extern const _Dconst _FSnan, _LDenorm, _LNan, _LSnan;
__declspec(dllimport) short __cdecl _Exp(double *, double, short);
__declspec(dllimport) double __cdecl _Cosh(double, double);
__declspec(dllimport) double __cdecl _Sinh(double, double);
__declspec(dllimport) float __cdecl _FSinh(float, float);
__declspec(dllimport) double __cdecl _Stod(const char *, char **, long);
__declspec(dllimport) double __cdecl _Stodx(const char *, char **, long, int *);
__declspec(dllimport) float __cdecl _Stofx(const char *, char **, long, int *);
__declspec(dllimport) unsigned long __cdecl _Stoulx(const char *, char **, int, int *);
__declspec(dllimport) long __cdecl _Stolx(const char *, char **, int, int *);
__declspec(dllimport) long long __cdecl _Stollx(const char *, char **, int, int *);
__declspec(dllimport) unsigned long long __cdecl _Stoull(const char *, char **, int);
}
namespace std { __declspec(dllimport) extern const long long _BADOFF; }

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ================================================================== exceptions */
static void test_throwers()
{
    int hit = 0;
    try { std::_Xlength_error("string too long"); }
    catch (const std::length_error &e) { hit = !strcmp(e.what(), "string too long"); CHECK(typeid(e) == typeid(std::length_error)); }
    CHECK(hit);
    hit = 0;                                              /* a base class catches, what() through the vftable */
    try { std::_Xout_of_range("invalid vector subscript"); }
    catch (const std::logic_error &e) { hit = !strcmp(e.what(), "invalid vector subscript") && dynamic_cast<const std::out_of_range *>(&e) != nullptr; }
    CHECK(hit);
    hit = 0;                                              /* by value: the base class's copy constructor slices */
    try { std::_Xinvalid_argument("bad arg"); }
    catch (std::logic_error e) { hit = !strcmp(e.what(), "bad arg") && typeid(e) == typeid(std::logic_error) && dynamic_cast<std::invalid_argument *>(&e) == nullptr; }
    CHECK(hit);
    hit = 0;
    try { std::_Xruntime_error("rt"); } catch (const std::out_of_range &) { hit = -1; } catch (const std::exception &e) { hit = !strcmp(e.what(), "rt"); }
    CHECK(hit == 1);
    hit = 0;
    try { std::_Xoverflow_error("ovf"); } catch (const std::runtime_error &e) { hit = !strcmp(e.what(), "ovf") && typeid(e) == typeid(std::overflow_error); }
    CHECK(hit);
    hit = 0;
    try { std::_Xbad_alloc(); } catch (const std::bad_alloc &e) { hit = !strcmp(e.what(), "bad allocation"); }
    CHECK(hit);
    hit = 0;
    try { std::_Xbad_function_call(); } catch (const std::exception &e) { hit = !strcmp(e.what(), "bad function call") && typeid(e) == typeid(std::bad_function_call); }
    CHECK(hit);
    hit = 0;
    try { std::_Xregex_error(std::regex_constants::error_brack); }
    catch (const std::regex_error &e) { hit = e.code() == std::regex_constants::error_brack && strstr(e.what(), "error_brack") != nullptr; }
    CHECK(hit);
    hit = 0;
    try { std::_Xlength_error("x"); } catch (...) { hit = 1; }
    CHECK(hit);
    hit = 0;                                              /* the type name the program sees */
    try { std::_Xlength_error("x"); } catch (const std::exception &e) { hit = !strcmp(typeid(e).name(), "class std::length_error"); }
    CHECK(hit);
    hit = 0;                                              /* many throws in a row */
    for (int i = 0; i < 300; i++) try { std::_Xlength_error("loop"); } catch (const std::length_error &) { hit++; }
    CHECK(hit == 300);
}

struct test_category : std::error_category {
    test_category() { _Addr = (uintptr_t)this; }
    const char *name() const noexcept override { return "test"; }
    std::string message(int) const override { return std::string(); }
};
std::error_condition std::error_category::default_error_condition(int v) const noexcept { return error_condition(v, *this); }
bool std::error_category::equivalent(int, const error_condition &) const noexcept { return false; }
bool std::error_category::equivalent(const error_code &, int) const noexcept { return false; }

static void test_system_errors()
{
    static const struct { int value; const char *what; } cpp[] = {
        { 16, "device or resource busy: device or resource busy" }, { 22, "invalid argument: invalid argument" },
        { 3, "no such process: no such process" }, { 12, "not enough memory: not enough memory" },
        { 1, "operation not permitted: operation not permitted" }, { 36, "resource deadlock would occur: resource deadlock would occur" },
        { 11, "resource unavailable try again: resource unavailable try again" } };
    for (int i = 0; i < 7; i++) {
        int hit = 0;
        try { std::_Throw_Cpp_error(i); }
        catch (const std::system_error &e) {
            hit = e.code().value() == cpp[i].value && !strcmp(e.what(), cpp[i].what);
            if (!hit) printf("  _Throw_Cpp_error(%d): %d '%s'\n", i, e.code().value(), e.what());
            const std::error_category &cat = e.code().category();
            CHECK(!strcmp(cat.name(), "generic"));
        }
        CHECK(hit);
    }
    /* _Throw_C_error: _Thrd_nomem/_Thrd_timedout -> EAGAIN, _Thrd_busy -> EBUSY, _Thrd_error -> EINVAL */
    static const int c_codes[][2] = { { 1, 11 }, { 2, 11 }, { 3, 16 }, { 4, 22 } };
    for (auto &c : c_codes) {
        int v = -1;
        try { std::_Throw_C_error(c[0]); } catch (const std::system_error &e) { v = e.code().value(); }
        CHECK(v == c[1]);
    }
    /* the generic category the exception refers to */
    try { std::_Throw_Cpp_error(5); }
    catch (const std::system_error &e) {
        const std::error_category &cat = e.code().category();
        std::string m = cat.message(36);
        CHECK(!strcmp(m.c_str(), "resource deadlock would occur"));
        std::string u = cat.message(12345);                /* unknown */
        CHECK(!strcmp(u.c_str(), "unknown error"));
        std::error_condition c = cat.default_error_condition(36);
        CHECK(c.value() == 36 && c.category() == cat);
        CHECK(cat.equivalent(36, c) && !cat.equivalent(35, c));
        CHECK(cat.equivalent(e.code(), 36) && !cat.equivalent(e.code(), 1));
        test_category other;
        CHECK(!cat.equivalent(std::error_code(36, other), 36));
        CHECK(!cat.equivalent(36, std::error_condition(36, other)));
    }
    /* future_error keeps the program's category; what() names the error */
    test_category fcat;
    int hit = 0;
    try { std::_Throw_future_error(std::error_code(2, fcat)); }
    catch (const std::logic_error &e) {
        const std::future_error *fe = dynamic_cast<const std::future_error *>(&e);
        hit = fe && fe->code().value() == 2 && &fe->code().category() == &fcat && !strcmp(e.what(), "future already retrieved");
    }
    CHECK(hit);
    hit = 0;
    try { std::_Throw_future_error(std::error_code(99, fcat)); } catch (const std::future_error &e) { hit = !strcmp(e.what(), "unknown future error"); }
    CHECK(hit);
}

static void test_error_maps()
{
    CHECK(!strcmp(std::_Syserror_map(2), "no such file or directory"));
    CHECK(!strcmp(std::_Syserror_map(36), "resource deadlock would occur"));
    CHECK(!strcmp(std::_Syserror_map(100), "address in use"));
    CHECK(!strcmp(std::_Syserror_map(140), "operation would block"));
    const char *u1 = std::_Syserror_map(1233), *u2 = std::_Syserror_map(1234);   /* unknown: one shared message */
    CHECK(u1 && u1 == u2 && !strcmp(u1, "unknown error"));
    CHECK(std::_Winerror_map(2) == 2 && std::_Winerror_map(5) == 13 && std::_Winerror_map(87) == 22);
    CHECK(std::_Winerror_map(123) == 2 && std::_Winerror_map(10035) == 140 && std::_Winerror_map(10065) == 110);
    CHECK(std::_Winerror_map(0) == 0 && std::_Winerror_map(99999) == 0 && std::_Winerror_map(-1) == 0);
    char buf[256], fm[256];
    unsigned long n = std::_Winerror_message(2, buf, sizeof buf);
    unsigned long nf = FormatMessageA(0x1000 | 0x200, nullptr, 2, 0, fm, sizeof fm, nullptr);
    CHECK(n > 0 && n <= nf && !memcmp(buf, fm, n) && buf[n] == 0 && buf[n - 1] != '\n');
    memset(buf, 'a', sizeof buf);                         /* too small: 0, buffer untouched */
    CHECK(std::_Winerror_message(2, buf, 2) == 0 && buf[0] == 'a');
}

/* exception_ptr */
static int obj_copies, obj_dtors;
struct Obj {
    int v;
    Obj(int x) : v(x) {}
    Obj(const Obj &o) : v(o.v) { obj_copies++; }
    ~Obj() { obj_dtors++; }
};
/* the throw descriptor MSVC generates for Obj (what __GetExceptionInfo returns) */
struct EXCEPTION_RECORD_ { unsigned long code, flags; void *rec, *addr; unsigned long n; unsigned long long info[15]; };
struct EXCEPTION_POINTERS_ { EXCEPTION_RECORD_ *rec; void *ctx; };
static const void *captured_throwinfo;
static int capture_filter(EXCEPTION_POINTERS_ *ep) { captured_throwinfo = (const void *)ep->rec->info[2]; return 1; }
__declspec(noinline) static void throw_obj() { throw Obj(1); }
static void get_throwinfo()
{
    __try { throw_obj(); }
    __except (capture_filter((EXCEPTION_POINTERS_ *)_exception_info())) {}
}
static void test_exception_ptr()
{
    std::exception_ptr a, b, c;
    __ExceptionPtrCreate(&a); __ExceptionPtrCreate(&b); __ExceptionPtrCreate(&c);
    CHECK(!__ExceptionPtrToBool(&a) && __ExceptionPtrCompare(&a, &b));
    __ExceptionPtrCurrentException(&a);                   /* no exception: null */
    CHECK(!__ExceptionPtrToBool(&a));
    obj_copies = obj_dtors = 0;
    try { throw Obj(7); } catch (...) { __ExceptionPtrCurrentException(&a); }
    CHECK(__ExceptionPtrToBool(&a) && obj_copies == 1);   /* its own copy survives the catch */
    __ExceptionPtrCopy(&b, &a);
    CHECK(__ExceptionPtrCompare(&a, &b) && !__ExceptionPtrCompare(&a, &c));
    int got = 0;
    try { __ExceptionPtrRethrow(&b); } catch (Obj &o) { got = o.v; }
    CHECK(got == 7);
    got = 0;
    try { __ExceptionPtrRethrow(&a); } catch (const Obj &o) { got = o.v + 1; } catch (...) { got = -1; }
    CHECK(got == 8);
    __ExceptionPtrSwap(&b, &c);
    CHECK(!__ExceptionPtrToBool(&b) && __ExceptionPtrToBool(&c) && __ExceptionPtrCompare(&a, &c));
    __ExceptionPtrAssign(&b, &a);
    CHECK(__ExceptionPtrCompare(&a, &b));
    int dtors = obj_dtors;
    __ExceptionPtrDestroy(&a); __ExceptionPtrDestroy(&b);
    CHECK(obj_dtors == dtors);                            /* c still holds it */
    __ExceptionPtrDestroy(&c);
    CHECK(obj_dtors == dtors + 1);
    CHECK(!__ExceptionPtrToBool(&c));
    /* make_exception_ptr: copy an object given its throw descriptor */
    Obj src(42);
    get_throwinfo();
    CHECK(captured_throwinfo != nullptr);
    __ExceptionPtrCreate(&a);
    __ExceptionPtrCopyException(&a, &src, captured_throwinfo);
    got = 0;
    try { __ExceptionPtrRethrow(&a); } catch (Obj &o) { got = o.v; }
    CHECK(got == 42);
    __ExceptionPtrDestroy(&a);
    /* an exception thrown by msvcp140 itself */
    __ExceptionPtrCreate(&a);
    try { std::_Xlength_error("kept"); } catch (...) { __ExceptionPtrCurrentException(&a); }
    const char *what = nullptr;
    try { __ExceptionPtrRethrow(&a); } catch (const std::length_error &e) { what = e.what(); CHECK(!strcmp(what, "kept")); }
    CHECK(what != nullptr);
    /* _Rethrow_future_exception takes its exception_ptr by value and releases it */
    __ExceptionPtrCopy(&b, &a);
    got = 0;
    try { std::_Rethrow_future_exception(b); } catch (const std::length_error &) { got = 1; }
    CHECK(got == 1);
    __ExceptionPtrDestroy(&a);
    /* rethrowing a null exception_ptr: std::bad_exception */
    __ExceptionPtrCreate(&a);
    got = 0;
    try { __ExceptionPtrRethrow(&a); } catch (const std::exception &e) { got = typeid(e) == typeid(std::bad_exception) && !strcmp(e.what(), "bad exception"); }
    CHECK(got);
}

static int unwinding_seen = -1, unwinding_count = -1;
struct Probe { ~Probe() { unwinding_seen = std::uncaught_exception(); unwinding_count = std::uncaught_exceptions(); } };
static void test_uncaught()
{
    CHECK(!std::uncaught_exception() && std::uncaught_exceptions() == 0);
    try { Probe p; throw 1; } catch (int) {}
    CHECK(unwinding_seen == 1 && unwinding_count == 1);
    { Probe p; }
    CHECK(unwinding_seen == 0 && unwinding_count == 0);
}

/* ================================================================== time */
static void test_time()
{
    xtime t, t2;
    CHECK(xtime_get(&t, 1) == 1);
    unsigned long long ft; GetSystemTimeAsFileTime(&ft);
    long long unix_now = (long long)(ft / 10000000ull) - 11644473600ll;
    CHECK(t.sec >= unix_now - 2 && t.sec <= unix_now + 2 && t.nsec >= 0 && t.nsec < 1000000000);
    CHECK(xtime_get(&t, 0) == 0 && xtime_get(&t, 2) == 0);  /* only TIME_UTC */
    long long ticks = _Xtime_get_ticks();
    CHECK(ticks / 10000000 >= unix_now - 2 && ticks / 10000000 <= unix_now + 2);
    t = { 10, 500000000 }; t2 = { 9, 999999999 };
    CHECK(_Xtime_diff_to_millis2(&t, &t2) == 501);        /* rounded up */
    CHECK(_Xtime_diff_to_millis2(&t2, &t) == 0);          /* in the past */
    t2 = t;
    CHECK(_Xtime_diff_to_millis2(&t, &t2) == 0);
    t = { 10, 0 }; t2 = { 9, 999000000 };
    CHECK(_Xtime_diff_to_millis2(&t, &t2) == 1);
    xtime_get(&t, 1); t.sec += 2;
    long d = _Xtime_diff_to_millis(&t);
    CHECK(d > 1000 && d <= 2000);
    t.sec -= 10;
    CHECK(_Xtime_diff_to_millis(&t) == 0);
    long long f; QueryPerformanceFrequency(&f);
    CHECK(_Query_perf_frequency() == f && f > 0);
    long long c1 = _Query_perf_counter(); Sleep(10); long long c2 = _Query_perf_counter();
    CHECK(c2 - c1 >= f / 200);
}

/* ================================================================== mutexes, condition variables, threads */
struct trylock_arg { Mtx *m; int result; };
static int __cdecl trylock_thread(void *p)
{
    trylock_arg *a = (trylock_arg *)p;
    a->result = _Mtx_trylock(a->m);
    if (a->result == 0) _Mtx_unlock(a->m);
    return 5;
}
static int __cdecl timedlock_thread(void *p)
{
    trylock_arg *a = (trylock_arg *)p;
    xtime t; xtime_get(&t, 1);
    t.nsec += 100000000; if (t.nsec >= 1000000000) { t.sec++; t.nsec -= 1000000000; }
    a->result = _Mtx_timedlock(a->m, &t);
    if (a->result == 0) _Mtx_unlock(a->m);
    return 0;
}
static void test_mtx()
{
    Mtx *m = nullptr;
    CHECK(_Mtx_init(&m, 0) == 0 && m);
    CHECK(m->thread_id == -1 && m->count == 0 && m->srw == nullptr);
    CHECK(_Mtx_lock(m) == 0 && m->thread_id == (long)GetCurrentThreadId() && m->count == 1 && m->srw != nullptr);
    CHECK(_Mtx_current_owns(m));
    CHECK(_Mtx_lock(m) == 3 && m->count == 1);            /* not recursive: _Thrd_busy, count unchanged */
    CHECK(_Mtx_unlock(m) == 0 && m->thread_id == -1 && m->count == 0 && m->srw == nullptr);
    CHECK(!_Mtx_current_owns(m));
    _Mtx_unlock(m);                                       /* unbalanced unlocks only count down, as Windows */
    CHECK(m->count == -1 && m->thread_id == -1);
    _Mtx_unlock(m);
    CHECK(m->count == -2);
    _Mtx_destroy(m);

    /* std::mutex (try) and std::recursive_mutex (try|recursive), initialised in place */
    Mtx sm, rm;
    memset(&sm, 0x55, sizeof sm);
    _Mtx_init_in_situ(&sm, 2);
    CHECK(sm.type == 2 && sm.thread_id == -1 && sm.count == 0 && sm.srw == nullptr);
    CHECK(_Mtx_trylock(&sm) == 0 && sm.count == 1);
    CHECK(_Mtx_trylock(&sm) == 3);                        /* owner again: busy */
    trylock_arg ta = { &sm, -1 };
    _Thrd_t t;
    CHECK(_Thrd_create(&t, trylock_thread, &ta) == 0);
    int code = 0;
    CHECK(_Thrd_join(t, &code) == 0 && code == 5 && ta.result == 3);   /* another thread: busy */
    ta.result = -1;
    CHECK(_Thrd_create(&t, timedlock_thread, &ta) == 0);
    CHECK(_Thrd_join(t, nullptr) == 0 && ta.result == 2);  /* _Thrd_timedout after 100 ms */
    _Mtx_unlock(&sm);
    ta.result = -1;
    CHECK(_Thrd_create(&t, trylock_thread, &ta) == 0 && _Thrd_join(t, nullptr) == 0 && ta.result == 0);
    ta.result = -1;
    CHECK(_Thrd_create(&t, timedlock_thread, &ta) == 0 && _Thrd_join(t, nullptr) == 0 && ta.result == 0);
    xtime past = { 0, 0 };
    CHECK(_Mtx_timedlock(&sm, &past) == 0);               /* free: a zero timeout still locks */
    CHECK(_Mtx_timedlock(&sm, &past) == 3);               /* zero timeout on a held lock: busy, not timed out */
    _Mtx_unlock(&sm);
    _Mtx_destroy_in_situ(&sm);
    _Mtx_init_in_situ(&rm, 0x102);
    CHECK(_Mtx_lock(&rm) == 0 && _Mtx_lock(&rm) == 0 && _Mtx_trylock(&rm) == 0 && rm.count == 3);
    _Mtx_unlock(&rm); _Mtx_unlock(&rm);
    CHECK(rm.count == 1 && _Mtx_current_owns(&rm));
    _Mtx_unlock(&rm);
    CHECK(rm.count == 0 && rm.thread_id == -1 && rm.srw == nullptr);
    /* VS 2022's constexpr std::mutex: zero-initialised apart from the type */
    Mtx cm; memset(&cm, 0, sizeof cm); cm.type = 2;
    CHECK(_Mtx_lock(&cm) == 0 && _Mtx_unlock(&cm) == 0 && cm.thread_id == -1);
    CHECK(_Mtx_getconcrtcs(&cm) == (void *)&cm.unused);
    /* condition waits hand the ownership back and forth */
    _Mtx_lock(&cm);
    _Mtx_clear_owner(&cm);
    CHECK(cm.thread_id == -1 && cm.count == 0 && !_Mtx_current_owns(&cm));
    _Mtx_reset_owner(&cm);
    CHECK(cm.thread_id == (long)GetCurrentThreadId() && cm.count == 1 && _Mtx_current_owns(&cm));
    _Mtx_unlock(&cm);
    /* plain mutexes count re-locks of the owner */
    Mtx pm; _Mtx_init_in_situ(&pm, 1);
    CHECK(_Mtx_lock(&pm) == 0 && _Mtx_lock(&pm) == 0 && pm.count == 2);
    _Mtx_unlock(&pm); _Mtx_unlock(&pm);
    CHECK(pm.count == 0 && pm.srw == nullptr);
}

struct cnd_arg { Mtx *m; Cnd *c; long started; int ready; int result; int timed; void *ev; long nthreads; };
static int __cdecl cnd_thread(void *p)
{
    cnd_arg *a = (cnd_arg *)p;
    _Mtx_lock(a->m);
    if (__atomic_add_fetch(&a->started, 1, __ATOMIC_SEQ_CST) == a->nthreads) SetEvent(a->ev);
    int r = 0;
    while (!a->ready && r == 0) {
        if (a->timed) { xtime t; xtime_get(&t, 1); t.sec += 5; r = _Cnd_timedwait(a->c, a->m, &t); }
        else r = _Cnd_wait(a->c, a->m);
    }
    CHECK(_Mtx_current_owns(a->m) && a->m->count == 1);
    if (r) a->result = r;
    _Mtx_unlock(a->m);
    return 0;
}
static int __cdecl at_exit_thread(void *p)
{
    cnd_arg *a = (cnd_arg *)p;
    _Mtx_lock(a->m);
    _Cnd_register_at_thread_exit(a->c, a->m, &a->ready);
    _Cnd_do_broadcast_at_thread_exit();                   /* what the CRT does as the thread ends */
    return 0;
}
static void test_cnd()
{
    Mtx *m; Cnd *c;
    CHECK(_Mtx_init(&m, 2) == 0 && _Cnd_init(&c) == 0 && c->cv == nullptr);
    _Cnd_destroy(nullptr);
    cnd_arg a = { m, c, 0, 0, 0, 0, CreateEventA(nullptr, 0, 0, nullptr), 1 };
    _Thrd_t t[4];
    for (int timed = 0; timed < 2; timed++) {             /* signal */
        a.started = 0; a.ready = 0; a.timed = timed;
        CHECK(_Thrd_create(&t[0], cnd_thread, &a) == 0);
        WaitForSingleObject(a.ev, 0xFFFFFFFF);
        _Mtx_lock(m); a.ready = 1; _Mtx_unlock(m);
        CHECK(_Cnd_signal(c) == 0);
        CHECK(_Thrd_join(t[0], nullptr) == 0 && a.result == 0);
    }
    a.started = 0; a.ready = 0; a.timed = 0; a.nthreads = 4;   /* broadcast */
    for (int i = 0; i < 4; i++) CHECK(_Thrd_create(&t[i], cnd_thread, &a) == 0);
    WaitForSingleObject(a.ev, 0xFFFFFFFF);
    _Mtx_lock(m); a.ready = 1; _Mtx_unlock(m);
    CHECK(_Cnd_broadcast(c) == 0);
    for (int i = 0; i < 4; i++) CHECK(_Thrd_join(t[i], nullptr) == 0);
    CHECK(a.result == 0);
    a.nthreads = 1;
    /* the condition variable is a Windows CONDITION_VARIABLE at offset 8 */
    a.started = 0; a.ready = 0;
    CHECK(_Thrd_create(&t[0], cnd_thread, &a) == 0);
    WaitForSingleObject(a.ev, 0xFFFFFFFF);
    _Mtx_lock(m); a.ready = 1; _Mtx_unlock(m);
    WakeConditionVariable(&c->cv);
    CHECK(_Thrd_join(t[0], nullptr) == 0);
    /* time out */
    _Mtx_lock(m);
    xtime before, after, xt;
    xtime_get(&before, 1);
    xt = before; xt.nsec += 300000000; if (xt.nsec >= 1000000000) { xt.sec++; xt.nsec -= 1000000000; }
    int r = _Cnd_timedwait(c, m, &xt);
    if (r == 0) r = _Cnd_timedwait(c, m, &xt);            /* a spurious wakeup */
    xtime_get(&after, 1);
    CHECK(r == 2 && _Mtx_current_owns(m) && m->count == 1);
    CHECK(_Xtime_diff_to_millis2(&after, &before) >= 290);
    xtime past = { 1, 0 };
    CHECK(_Cnd_timedwait(c, m, &past) == 2);              /* already passed */
    _Mtx_unlock(m);
    /* notify_all_at_thread_exit */
    a.ready = 0;
    CHECK(_Thrd_create(&t[0], at_exit_thread, &a) == 0);
    CHECK(_Thrd_join(t[0], nullptr) == 0);
    CHECK(a.ready == 1 && _Mtx_trylock(m) == 0);          /* flag set, mutex released by the exiting thread */
    _Mtx_unlock(m);
    _Mtx_lock(m);                                         /* unregistered entries are not broadcast */
    _Cnd_register_at_thread_exit(c, m, &a.ready);
    _Cnd_unregister_at_thread_exit(m);
    a.ready = 0;
    _Cnd_do_broadcast_at_thread_exit();
    CHECK(a.ready == 0 && _Mtx_current_owns(m));
    _Mtx_unlock(m);
    Cnd sc; memset(&sc, 0x55, sizeof sc);
    _Cnd_init_in_situ(&sc);
    CHECK(sc.cv == nullptr && _Cnd_signal(&sc) == 0);
    _Cnd_destroy_in_situ(&sc);
    _Cnd_destroy(c); _Mtx_destroy(m);
    CloseHandle(a.ev);
}

static int __cdecl ret_thread(void *p) { return (int)(long long)p; }
static unsigned __stdcall start_thread(void *p) { *(unsigned *)p = GetCurrentThreadId(); return 77; }
static int __cdecl exit_thread(void *) { _Thrd_exit(9); }
static void test_thrd()
{
    _Thrd_t t;
    int code = 0;
    CHECK(_Thrd_create(&t, ret_thread, (void *)123) == 0 && t._Hnd && t._Id);
    CHECK(_Thrd_join(t, &code) == 0 && code == 123);
    unsigned tid = 0;
    CHECK(_Thrd_start(&t, start_thread, &tid) == 0);
    CHECK(_Thrd_join(t, &code) == 0 && code == 77 && tid == t._Id);
    CHECK(_Thrd_create(&t, exit_thread, nullptr) == 0 && _Thrd_join(t, &code) == 0 && code == 9);
    _Thrd_t bad = { (void *)(long long)0x12340, 1 };       /* invalid handle: _Thrd_error */
    CHECK(_Thrd_join(bad, &code) == 4);
    CHECK(_Thrd_detach(bad) == 4);
    CHECK(_Thrd_create(&t, ret_thread, nullptr) == 0 && _Thrd_detach(t) == 0);
    _Thrd_t cur = _Thrd_current(), cur2 = _Thrd_current();
    CHECK(cur._Id == GetCurrentThreadId() && _Thrd_equal(cur, cur2) && !_Thrd_equal(cur, t));
    CHECK(_Thrd_id() == GetCurrentThreadId());
    CHECK(Concurrency::details::platform::GetCurrentThreadId() == (long)GetCurrentThreadId());
    unsigned hc = _Thrd_hardware_concurrency();
    CHECK(hc >= 1 && hc <= 4096);
    xtime before, after, xt;
    xtime_get(&before, 1);
    xt = before; xt.nsec += 50000000; if (xt.nsec >= 1000000000) { xt.sec++; xt.nsec -= 1000000000; }
    _Thrd_sleep(&xt);
    xtime_get(&after, 1);
    CHECK(_Xtime_diff_to_millis2(&after, &before) >= 49);
    xt = { 1, 0 };
    _Thrd_sleep(&xt);                                     /* in the past: returns at once */
    _Thrd_yield();
}

static long lockit_flag;
static int __cdecl lockit_thread(void *)
{
    std::_Lockit l(2);
    lockit_flag = 1;
    return 0;
}
static int __stdcall once_cb(void *, void *arg, void **) { (*(int *)arg)++; return 1; }
static int __stdcall once_fail(void *, void *arg, void **) { (*(int *)arg)++; return 0; }
static void test_locks()
{
    _Thrd_t t;
    {
        std::_Init_locks il;
        std::_Lockit outer(2);
        {
            std::_Lockit inner(2);                        /* recursive */
            std::_Lockit other(3);
            lockit_flag = 0;
            CHECK(_Thrd_create(&t, lockit_thread, nullptr) == 0);
            Sleep(100);
            CHECK(lockit_flag == 0);                      /* blocked while we hold lock 2 */
        }
        Sleep(30);
        CHECK(lockit_flag == 0);                          /* still held once */
    }
    _Thrd_join(t, nullptr);
    CHECK(lockit_flag == 1);
    {
        std::_Lockit def;                                 /* the default lock (0) */
        std::_Lockit big(1000);                           /* out of range: lock 0 as well */
    }
    std::_Lockit::_Lockit_ctor(5);
    std::_Lockit::_Lockit_dtor(5);
    {
        alignas(8) char raw[sizeof(std::_Lockit)];
        std::_Lockit *l = (std::_Lockit *)raw;
        std::_Lockit::_Lockit_ctor(l, 4);
        CHECK(l->type() == 4);
        std::_Lockit::_Lockit_dtor(l);
        std::_Lockit::_Lockit_ctor(l);
        CHECK(l->type() == 0);
        std::_Lockit::_Lockit_dtor(l);
        std::_Lockit::_Lockit_ctor(l, -3);                /* out of range: the default lock */
        CHECK(l->type() == 0);
        std::_Lockit::_Lockit_dtor(l);
        std::_Init_locks a, b;
        a = b;
        std::_Init_locks::_Init_locks_ctor(&a);
        std::_Init_locks::_Init_locks_dtor(&a);
    }
    std::once_flag f = { nullptr };
    int calls = 0;
    CHECK(std::_Execute_once(f, once_cb, &calls) == 1 && calls == 1);
    CHECK(std::_Execute_once(f, once_cb, &calls) == 1 && calls == 1);   /* done once */
    std::once_flag g = { nullptr };
    calls = 0;
    CHECK(std::_Execute_once(g, once_fail, &calls) == 0 && calls == 1); /* failure: not done */
    CHECK(std::_Execute_once(g, once_cb, &calls) == 1 && calls == 2);
    unsigned r1 = std::_Random_device(), r2 = std::_Random_device(), r3 = std::_Random_device();
    CHECK(!(r1 == r2 && r2 == r3));
}

static void *chore_event;
static void __cdecl chore_cb(void *arg) { SetEvent(arg); }
static void test_chores()
{
    using namespace Concurrency::details;
    void *ev = CreateEventA(nullptr, 0, 0, nullptr);
    _Threadpool_chore ch = { nullptr, nullptr, nullptr };
    CHECK(_Schedule_chore(&ch) == 0 && ch._M_work != nullptr);   /* no callback: nothing runs */
    _Release_chore(&ch);
    CHECK(ch._M_work == nullptr);
    ch = { nullptr, chore_cb, ev };
    CHECK(_Schedule_chore(&ch) == 0 && ch._M_work && ch._M_callback == chore_cb && ch._M_data == ev);
    CHECK(WaitForSingleObject(ev, 2000) == 0);
    _Threadpool_chore old = ch;
    CHECK(_Schedule_chore(&ch) == 0 && ch._M_work != old._M_work);   /* every schedule makes new work */
    CHECK(WaitForSingleObject(ev, 2000) == 0);
    _Release_chore(&old);
    CHECK(_Reschedule_chore(&ch) == 0);
    CHECK(WaitForSingleObject(ev, 2000) == 0);
    _Release_chore(&ch);
    CHECK(!ch._M_work && ch._M_callback == chore_cb);
    _Release_chore(&ch);                                  /* again: nothing to release */
    CHECK(_Reschedule_chore(&ch) != 0);                   /* no work */
    CHECK(!_Task_impl_base::_IsNonBlockingThread());
    unsigned id1 = platform::GetNextAsyncId(), id2 = platform::GetNextAsyncId();
    CHECK(id1 != 0 && id2 == id1 + 1);
    void *frames[8] = { 0 };
    CHECK(platform::CaptureCallstack(frames, 0, 8) >= 1 && frames[0] != nullptr);
    CHECK(platform::CaptureCallstack(frames, 0, 0) == 0);
    Concurrency::task_continuation_context tcc;            /* the default context: no apartment */
    CHECK(tcc._M_context == nullptr && tcc._M_type == 0);
    _TaskEventLogger log = { nullptr, false, false };       /* ETW only: nothing changes */
    log._LogScheduleTask(false); log._LogWorkItemStarted(); log._LogWorkItemCompleted();
    log._LogTaskExecutionCompleted(); log._LogTaskCompleted(); log._LogCancelTask();
    CHECK(!log._M_task && !log._M_scheduled);
    _ExceptionHolder holder; memset(&holder, 0, sizeof holder);
    holder.ReportUnhandledError();                        /* only WinRT errors are reported */
    CloseHandle(ev);
    (void)chore_event;
}

/* ================================================================== <ymath.h> */
static void test_ymath()
{
    CHECK(_Inf._Double > 1e308 && _Inf._Double == _Hugeval._Double && _LInf._Double == _Inf._Double);
    CHECK(_Nan._Double != _Nan._Double && _Snan._Double != _Snan._Double && _FNan._Float != _FNan._Float);
    CHECK(_FInf._Float > 1e38f && _Denorm._Double > 0 && _Denorm._Double < 1e-300 && _FDenorm._Float > 0);
    CHECK(std::_BADOFF == -1);
    double d = 0; CHECK(_Dtest(&d) == 0);
    d = 1.5; CHECK(_Dtest(&d) == -1);
    d = _Denorm._Double; CHECK(_Dtest(&d) == -2);
    d = _Inf._Double; CHECK(_Dtest(&d) == 1);
    d = _Nan._Double; CHECK(_Dtest(&d) == 2);
    long double ld = 0.5; CHECK(_LDtest(&ld) == -1);
    ld = _LNan._Long_double; CHECK(_LDtest(&ld) == 2);
    CHECK(_LSnan._Long_double != _LSnan._Long_double && _FSnan._Float != _FSnan._Float && _LDenorm._Long_double > 0);
    float f = _FInf._Float; CHECK(_FDtest(&f) == 1);
    f = 0; CHECK(_FDtest(&f) == 0);
    f = 1.0f; CHECK(_FExp(&f, 1.0f, 0) == -1 && f > 2.718f && f < 2.719f);
    f = 100.0f; CHECK(_FExp(&f, 1.0f, 0) == 1);           /* overflows float */
    ld = 0.0; CHECK(_LExp(&ld, 3.0, 2) == -1 && ld == 12.0);
    CHECK(_FCosh(0.0f, 2.0f) == 2.0f && _LCosh(0.0, 5.0) == 5.0 && _LSinh(0.0, 5.0) == 0.0);
    f = 2.0f; CHECK(_FDtest(&f) == -1);
    double x = 1.0;
    CHECK(_Exp(&x, 2.0, 1) == -1 && x > 10.873 && x < 10.874);     /* 2 * e * 2^1 */
    x = 1000.0;
    CHECK(_Exp(&x, 1.0, 0) == 1);                                    /* overflow */
    x = -1000.0;
    CHECK(_Exp(&x, 1.0, 0) == 0 && x == 0);                          /* underflow */
    CHECK(_Cosh(0.0, 3.0) == 3.0 && _Sinh(0.0, 3.0) == 0.0 && _FSinh(1.0f, 0.0f) == 0.0f);
    char *end;
    CHECK(_Stod("1.25xyz", &end, 2) == 125.0 && !strcmp(end, "xyz"));
    int err = -1;
    CHECK(_Stodx("1e400", &end, 0, &err) > 1e308 && err == 34);    /* ERANGE */
    CHECK(_Stodx("3.5", &end, 0, &err) == 3.5 && err == 0);
    CHECK(_Stofx("1e39", &end, 0, &err) > 1e38f && err == 34);
    CHECK(_Stolx("-42", &end, 10, &err) == -42 && err == 0);
    CHECK(_Stolx("99999999999", &end, 10, &err) == 2147483647 && err == 34);   /* 32-bit long */
    CHECK(_Stoulx("ff", &end, 16, &err) == 255 && err == 0);
    CHECK(_Stoulx("4294967296", &end, 10, &err) == 4294967295ul && err == 34);
    CHECK(_Stollx("-9223372036854775809", &end, 10, &err) == (-9223372036854775807ll - 1) && err == 34);
    CHECK(_Stoull("18446744073709551615", &end, 10) == 18446744073709551615ull);
    CHECK(_Stof("2.5", &end, 1) == 25.0f && _Stold("7", &end, -1) == 0.7L);
    CHECK(_Stoldx("1e999", &end, 0, &err) > 1e308 && err == 34);
    CHECK(_Stoul("12abc", &end, 10) == 12 && !strcmp(end, "abc"));
    CHECK(_Stoll("-0x10", &end, 16) == -16 && *end == 0);
    CHECK(_Stoullx("18446744073709551616", &end, 10, &err) == 18446744073709551615ull && err == 34);
    CHECK(_Stoullx("10", &end, 2, &err) == 2 && err == 0);
    CHECK(_Stod("abc", &end, 0) == 0 && !strcmp(end, "abc"));   /* nothing converted */
}

/* ================================================================== msvcp140_1: std::pmr */
namespace std { namespace pmr {
class memory_resource {
public:
    virtual ~memory_resource() noexcept {}
    void *allocate(size_t b, size_t a = 16) { return do_allocate(b, a); }
    void deallocate(void *p, size_t b, size_t a = 16) { do_deallocate(p, b, a); }
    bool is_equal(const memory_resource &o) const noexcept { return do_is_equal(o); }
private:
    virtual void *do_allocate(size_t, size_t) = 0;
    virtual void do_deallocate(void *, size_t, size_t) = 0;
    virtual bool do_is_equal(const memory_resource &) const noexcept = 0;
};
} }
extern "C" {
__declspec(dllimport) std::pmr::memory_resource *__cdecl _Aligned_new_delete_resource();
__declspec(dllimport) std::pmr::memory_resource *__cdecl _Unaligned_new_delete_resource();
__declspec(dllimport) std::pmr::memory_resource *__cdecl _Aligned_get_default_resource();
__declspec(dllimport) std::pmr::memory_resource *__cdecl _Unaligned_get_default_resource();
__declspec(dllimport) std::pmr::memory_resource *__cdecl _Aligned_set_default_resource(std::pmr::memory_resource *);
__declspec(dllimport) std::pmr::memory_resource *__cdecl _Unaligned_set_default_resource(std::pmr::memory_resource *);
__declspec(dllimport) std::pmr::memory_resource *__cdecl null_memory_resource();
}
static void test_memory_resource()
{
    std::pmr::memory_resource *nd = _Aligned_new_delete_resource(), *und = _Unaligned_new_delete_resource(), *nul = null_memory_resource();
    CHECK(nd && und && nul && nd != und && nd == _Aligned_new_delete_resource());
    void *p = nd->allocate(100, 64);
    CHECK(p && ((uintptr_t)p & 63) == 0);
    memset(p, 0xab, 100);
    nd->deallocate(p, 100, 64);
    p = nd->allocate(10, 8);
    CHECK(p != nullptr);
    nd->deallocate(p, 10, 8);
    p = und->allocate(48, 16);
    CHECK(p && ((uintptr_t)p & 15) == 0);
    und->deallocate(p, 48, 16);
    CHECK(nd->is_equal(*nd) && !nd->is_equal(*und) && !nul->is_equal(*nd) && nul->is_equal(*nul));
    int hit = 0;
    try { nul->allocate(1, 1); } catch (const std::bad_alloc &e) { hit = !strcmp(e.what(), "bad allocation"); }
    CHECK(hit);
    nul->deallocate(nullptr, 0, 1);                       /* a no-op */
    hit = 0;                                              /* impossible sizes: std::bad_alloc from the allocating resource */
    try { nd->allocate((size_t)-256, 64); } catch (const std::bad_alloc &) { hit = 1; }
    CHECK(hit);
    hit = 0;
    try { und->allocate((size_t)-256, 16); } catch (const std::bad_alloc &) { hit = 1; }
    CHECK(hit);
    CHECK(_Aligned_get_default_resource() == nd && _Unaligned_get_default_resource() == und);
    CHECK(_Aligned_set_default_resource(nul) == nd);
    CHECK(_Aligned_get_default_resource() == nul && _Unaligned_get_default_resource() == nul);
    CHECK(_Unaligned_set_default_resource(nullptr) == nul);   /* null: back to new/delete */
    CHECK(_Aligned_get_default_resource() == nd);
    CHECK(_Unaligned_set_default_resource(nullptr) == und);
}

/* ================================================================== msvcp140_atomic_wait */
extern "C" {
typedef bool (__stdcall *equal_cb)(const void *, void *, size_t, void *);
__declspec(dllimport) int __stdcall __std_atomic_wait_direct(const void *, void *, size_t, unsigned long);
__declspec(dllimport) void __stdcall __std_atomic_notify_one_direct(const void *);
__declspec(dllimport) void __stdcall __std_atomic_notify_all_direct(const void *);
__declspec(dllimport) int __stdcall __std_atomic_wait_indirect(const void *, void *, size_t, void *, equal_cb, unsigned long);
__declspec(dllimport) void __stdcall __std_atomic_notify_one_indirect(const void *);
__declspec(dllimport) void __stdcall __std_atomic_notify_all_indirect(const void *);
__declspec(dllimport) unsigned long __stdcall __std_atomic_set_api_level(unsigned long);
__declspec(dllimport) unsigned long long __stdcall __std_atomic_wait_get_deadline(unsigned long long);
__declspec(dllimport) unsigned long __stdcall __std_atomic_wait_get_remaining_timeout(unsigned long long);
__declspec(dllimport) bool __stdcall __std_atomic_has_cmpxchg16b();
__declspec(dllimport) unsigned char __stdcall __std_atomic_compare_exchange_128(long long *, long long, long long, long long *);
__declspec(dllimport) void *__stdcall __std_atomic_get_mutex(const void *);
__declspec(dllimport) void __stdcall __std_acquire_shared_mutex_for_instance(void *);
__declspec(dllimport) void __stdcall __std_release_shared_mutex_for_instance(void *);
__declspec(dllimport) void __stdcall __std_execution_wait_on_uchar(const volatile unsigned char *, unsigned char);
__declspec(dllimport) void __stdcall __std_execution_wake_by_address_all(const volatile void *);
__declspec(dllimport) void *__stdcall __std_create_threadpool_work(void (__stdcall *)(void *, void *, void *), void *, void *);
__declspec(dllimport) void __stdcall __std_submit_threadpool_work(void *);
__declspec(dllimport) void __stdcall __std_bulk_submit_threadpool_work(void *, size_t);
__declspec(dllimport) void __stdcall __std_close_threadpool_work(void *);
__declspec(dllimport) void __stdcall __std_wait_for_threadpool_work_callbacks(void *, int);
__declspec(dllimport) unsigned __stdcall __std_parallel_algorithms_hw_threads();
__declspec(dllimport) void *__stdcall __std_calloc_crt(size_t, size_t);
__declspec(dllimport) void __stdcall __std_free_crt(void *);
__declspec(dllimport) unsigned long __stdcall GetLastError(void);
__declspec(dllimport) void __stdcall AcquireSRWLockExclusive(void *);
__declspec(dllimport) void __stdcall ReleaseSRWLockExclusive(void *);
__declspec(dllimport) unsigned char __stdcall TryAcquireSRWLockExclusive(void *);
}
struct big { long long v[3]; };
static bool __stdcall big_equal(const void *s, void *c, size_t n, void *) { return !memcmp(s, c, n); }
static volatile int wait_word;
static big big_obj;
static volatile unsigned char exec_flag;
static int __cdecl waker_thread(void *p)
{
    Sleep(50);
    int kind = (int)(long long)p;
    if (kind == 0) { wait_word = 1; __std_atomic_notify_one_direct((const void *)&wait_word); }
    else if (kind == 1) { big_obj.v[2] = 9; __std_atomic_notify_all_indirect(&big_obj); }
    else { exec_flag = 1; __std_execution_wake_by_address_all(&exec_flag); }
    return 0;
}
static long work_count;
static void __stdcall work_cb(void *, void *ctx, void *) { __atomic_add_fetch((long *)ctx, 1, __ATOMIC_SEQ_CST); }
static void test_atomic_wait()
{
    int cmp = 0;
    wait_word = 0;
    CHECK(!__std_atomic_wait_direct((const void *)&wait_word, &cmp, 4, 30) && GetLastError() == 1460);   /* ERROR_TIMEOUT */
    cmp = 5;
    CHECK(__std_atomic_wait_direct((const void *)&wait_word, &cmp, 4, 0xFFFFFFFF));   /* differs: returns at once */
    _Thrd_t t;
    cmp = 0;
    CHECK(_Thrd_create(&t, waker_thread, (void *)0) == 0);
    while (wait_word == 0) __std_atomic_wait_direct((const void *)&wait_word, &cmp, 4, 0xFFFFFFFF);
    _Thrd_join(t, nullptr);
    __std_atomic_notify_all_direct((const void *)&wait_word);
    big c = big_obj;
    CHECK(!__std_atomic_wait_indirect(&big_obj, &c, sizeof c, nullptr, big_equal, 30) && GetLastError() == 1460);
    CHECK(_Thrd_create(&t, waker_thread, (void *)1) == 0);
    while (!memcmp(&big_obj, &c, sizeof c)) __std_atomic_wait_indirect(&big_obj, &c, sizeof c, nullptr, big_equal, 0xFFFFFFFF);
    _Thrd_join(t, nullptr);
    CHECK(big_obj.v[2] == 9);
    c = big_obj;
    c.v[0] = 77;
    CHECK(__std_atomic_wait_indirect(&big_obj, &c, sizeof c, nullptr, big_equal, 0xFFFFFFFF));   /* differs */
    __std_atomic_notify_one_indirect(&big_obj);
    exec_flag = 0;
    CHECK(_Thrd_create(&t, waker_thread, (void *)2) == 0);
    while (!exec_flag) __std_execution_wait_on_uchar(&exec_flag, 0);
    _Thrd_join(t, nullptr);
    CHECK(__std_atomic_set_api_level(2) == 3);
    CHECK(__std_atomic_wait_get_deadline(0xFFFFFFFF) == ~0ull);
    CHECK(__std_atomic_wait_get_remaining_timeout(~0ull) == 0xFFFFFFFF);
    unsigned long long dl = __std_atomic_wait_get_deadline(1000);
    unsigned long rem = __std_atomic_wait_get_remaining_timeout(dl);
    CHECK(rem > 900 && rem <= 1000);
    CHECK(__std_atomic_wait_get_remaining_timeout(__std_atomic_wait_get_deadline(0)) == 0);   /* passed */
    CHECK(__std_atomic_has_cmpxchg16b());
    alignas(16) long long d[2] = { 1, 2 };
    long long cmpv[2] = { 1, 2 };
    CHECK(__std_atomic_compare_exchange_128(d, 20, 10, cmpv) == 1 && d[0] == 10 && d[1] == 20);
    cmpv[0] = 3; cmpv[1] = 4;                             /* mismatch: the current value comes back */
    CHECK(__std_atomic_compare_exchange_128(d, 0, 0, cmpv) == 0 && cmpv[0] == 10 && cmpv[1] == 20 && d[0] == 10);
    void *m1 = __std_atomic_get_mutex(&d), *m2 = __std_atomic_get_mutex(&d);
    CHECK(m1 && m1 == m2);
    AcquireSRWLockExclusive(m1);                          /* an SRWLOCK */
    CHECK(!TryAcquireSRWLockExclusive(m1));
    ReleaseSRWLockExclusive(m1);
    __std_acquire_shared_mutex_for_instance(&d);
    CHECK(!TryAcquireSRWLockExclusive(m1));
    __std_release_shared_mutex_for_instance(&d);
    CHECK(TryAcquireSRWLockExclusive(m1));
    ReleaseSRWLockExclusive(m1);
    work_count = 0;
    void *w = __std_create_threadpool_work(work_cb, &work_count, nullptr);
    CHECK(w != nullptr);
    __std_submit_threadpool_work(w);
    __std_bulk_submit_threadpool_work(w, 5);
    __std_wait_for_threadpool_work_callbacks(w, 0);
    CHECK(work_count == 6);
    __std_close_threadpool_work(w);
    unsigned hw = __std_parallel_algorithms_hw_threads();
    CHECK(hw >= 1 && hw == _Thrd_hardware_concurrency());
    int *z = (int *)__std_calloc_crt(4, sizeof(int));
    CHECK(z && z[0] == 0 && z[3] == 0);
    __std_free_crt(z);
    CHECK(__std_calloc_crt((size_t)1 << 62, 16) == nullptr);   /* overflow */
}

int main(void)
{
    char path[260];
    void *h = GetModuleHandleA("msvcp140.dll");           /* served by Titania: no file next to the program */
    CHECK(h && GetModuleFileNameA(h, path, sizeof path) && strstr(path, "system32") != nullptr);
    test_throwers();
    test_system_errors();
    test_error_maps();
    test_exception_ptr();
    test_uncaught();
    test_time();
    test_mtx();
    test_cnd();
    test_thrd();
    test_locks();
    test_chores();
    test_ymath();
    test_memory_resource();
    test_atomic_wait();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("MSVCP OK\n");
    return 0;
}
extern "C" void __cdecl mainCRTStartup(void) { ExitProcess((unsigned)main()); }
