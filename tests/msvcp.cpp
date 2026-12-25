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
__declspec(dllimport) unsigned long __stdcall GetFileAttributesA(const char *);
__declspec(dllimport) const char *__stdcall GetCommandLineA(void);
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
} }
/* std::function<void()> as MSVC lays it out: 56 bytes of storage, then the _Func_base pointer */
namespace std {
struct _Func_base_ {
    virtual _Func_base_ *_Copy(void *) const = 0;
    virtual _Func_base_ *_Move(void *) = 0;
    virtual void _Do_call() = 0;
    virtual const void *_Target_type() const = 0;
    virtual void _Delete_this(bool) = 0;
};
template <class F> class function;
template <> class function<void __cdecl(void)> {
public:
    function(const function &o) { memcpy(this, &o, sizeof *this); if (o._Impl == (const _Func_base_ *)&o._Storage) _Impl = (_Func_base_ *)&_Storage; }
    function(_Func_base_ *impl, bool local) { memset(_Storage, 0, sizeof _Storage); _Impl = local ? (_Func_base_ *)_Storage : impl; if (local) memcpy(_Storage, impl, sizeof(void *) * 2); }
    ~function() {}
    alignas(16) char _Storage[56];
    _Func_base_ *_Impl;
};
}
namespace Concurrency { namespace details {
class _ContextCallback {
public:
    void *_M_context;
    __declspec(dllimport) void _CallInContext(std::function<void __cdecl(void)>, bool) const;
private:
    friend void ::test_chores();
    __declspec(dllimport) void _Assign(void *);
    __declspec(dllimport) void _Capture();
    __declspec(dllimport) void _Reset();
    __declspec(dllimport) static bool __cdecl _IsCurrentOriginSTA();
};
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
/* "msvcp.exe native" runs against Microsoft's msvcp140 from the VC++ redistributable (tests/vcredist_native.sh):
 * CHECK_B marks what Titania's builtin does where Microsoft's DLL behaves differently (or crashes); those
 * are known differences of the fallback, not checked there */
static bool native;
#define CHECK_B(c) do { if (!native) CHECK(c); } while (0)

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
    /* bug: the builtin named unknown codes "unknown future error"; Microsoft's what() returns NULL
     * (_Future_error_map), and this test crashed in strcmp against the real msvcp140 */
    try { std::_Throw_future_error(std::error_code(99, fcat)); } catch (const std::future_error &e) { hit = e.what() == nullptr; }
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
    /* the length without the line break, which stays in the buffer, unterminated at n (bug: the
     * builtin wrote a NUL at n and the test relied on it; Microsoft's msvcp140 does not) */
    CHECK(n > 0 && n <= nf && !memcmp(buf, fm, n) && buf[n - 1] != '\n' && (nf == n || buf[n] == '\r'));
    CHECK(n == 42 && !memcmp(buf, "The system cannot find the file specified.", 42));   /* the system message table, Windows wording */
    CHECK(std::_Winerror_message(5, buf, sizeof buf) == 17 && !memcmp(buf, "Access is denied.", 17));
    CHECK(std::_Winerror_message(3044, buf, sizeof buf) == 0);           /* no such message */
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
    /* (c is not read after __ExceptionPtrDestroy: Microsoft's msvcp140 leaves the destroyed object as it was) */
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
    CHECK_B(_Mtx_timedlock(&sm, &past) == 3);               /* zero timeout on a held lock: busy, not timed out */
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
        CHECK_B(l->type() == 0);
        std::_Lockit::_Lockit_dtor(l);
        std::_Lockit::_Lockit_ctor(l, -3);                /* out of range: the default lock */
        CHECK_B(l->type() == 0);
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
    /* (a chore without a callback is not tested: Microsoft's msvcp140 calls it anyway and crashes) */
    _Threadpool_chore ch = { nullptr, chore_cb, ev };
    CHECK(_Schedule_chore(&ch) == 0 && ch._M_work != nullptr);
    CHECK(WaitForSingleObject(ev, 2000) == 0);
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
    CHECK_B(_Reschedule_chore(&ch) != 0);                   /* no work */
    CHECK(!_Task_impl_base::_IsNonBlockingThread());
    unsigned id1 = platform::GetNextAsyncId(), id2 = platform::GetNextAsyncId();
    CHECK(id1 != 0 && id2 == id1 + 1);
    void *frames[8] = { 0 };
    CHECK(platform::CaptureCallstack(frames, 0, 8) >= 1 && frames[0] != nullptr);
    CHECK(platform::CaptureCallstack(frames, 0, 0) == 0);
    Concurrency::task_continuation_context tcc;            /* the default context: no apartment */
    CHECK_B(tcc._M_context == nullptr && tcc._M_type == 0);
    _TaskEventLogger log = { nullptr, false, false };       /* ETW only: nothing changes */
    log._LogScheduleTask(false); log._LogWorkItemStarted(); log._LogWorkItemCompleted();
    log._LogTaskExecutionCompleted(); log._LogTaskCompleted(); log._LogCancelTask();
    CHECK(!log._M_task && !log._M_scheduled);
    _ExceptionHolder holder; memset(&holder, 0, sizeof holder);
    holder.ReportUnhandledError();                        /* only WinRT errors are reported */
    /* _ContextCallback outside an STA: nothing to capture, the callback runs at once and is destroyed */
    _ContextCallback cc = { (void *)0xdeadbeef };
    cc._Assign(nullptr); cc._Capture(); cc._Reset();
    CHECK(cc._M_context == (void *)0xdeadbeef && !_ContextCallback::_IsCurrentOriginSTA());
    struct call_counter : std::_Func_base_ {
        int *calls, *deletes; bool *on_heap;
        _Func_base_ *_Copy(void *) const override { return nullptr; }
        _Func_base_ *_Move(void *) override { return nullptr; }
        void _Do_call() override { (*calls)++; }
        const void *_Target_type() const override { return nullptr; }
        void _Delete_this(bool heap) override { (*deletes)++; *on_heap = heap; }
    };
    int calls = 0, deletes = 0; bool heap = false;
    call_counter counter; counter.calls = &calls; counter.deletes = &deletes; counter.on_heap = &heap;
    std::function<void __cdecl(void)> fn(&counter, false);
    cc._CallInContext(fn, false);
    CHECK(calls == 1 && deletes == 1 && heap);           /* the impl is not in the argument's storage */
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
    CHECK_B(_Stodx("1e400", &end, 0, &err) > 1e308 && err == 34);    /* ERANGE */
    CHECK(_Stodx("3.5", &end, 0, &err) == 3.5 && err == 0);
    CHECK_B(_Stofx("1e39", &end, 0, &err) > 1e38f && err == 34);
    CHECK(_Stolx("-42", &end, 10, &err) == -42 && err == 0);
    CHECK_B(_Stolx("99999999999", &end, 10, &err) == 2147483647 && err == 34);   /* 32-bit long */
    CHECK(_Stoulx("ff", &end, 16, &err) == 255 && err == 0);
    CHECK_B(_Stoulx("4294967296", &end, 10, &err) == 4294967295ul && err == 34);
    CHECK_B(_Stollx("-9223372036854775809", &end, 10, &err) == (-9223372036854775807ll - 1) && err == 34);
    CHECK(_Stoull("18446744073709551615", &end, 10) == 18446744073709551615ull);
    CHECK(_Stof("2.5", &end, 1) == 25.0f && _Stold("7", &end, -1) == 0.7L);
    CHECK_B(_Stoldx("1e999", &end, 0, &err) > 1e308 && err == 34);
    CHECK(_Stoul("12abc", &end, 10) == 12 && !strcmp(end, "abc"));
    CHECK(_Stoll("-0x10", &end, 16) == -16 && *end == 0);
    CHECK_B(_Stoullx("18446744073709551616", &end, 10, &err) == 18446744073709551615ull && err == 34);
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
    CHECK_B(__std_atomic_wait_get_deadline(0xFFFFFFFF) == ~0ull);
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
    CHECK_B(!TryAcquireSRWLockExclusive(m1));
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

/* ================================================================== locales and iostreams
 * The classes below follow Microsoft's <xlocale>, <xiosbase>, <streambuf>, <ostream> and <istream>:
 * declaration order (vftables), access (decorated names), empty bases and virtual inheritance (the
 * layouts) come out as in MSVC-compiled programs. Members the headers define inline are written
 * here the same way, so the test exercises the layouts the headers read. */
extern "C" {
void *__cdecl __acrt_iob_func(unsigned);
int __cdecl fflush(void *);
void *__cdecl freopen(const char *, const char *, void *);
void *__cdecl fopen(const char *, const char *);
size_t __cdecl fread(void *, size_t, size_t, void *);
int __cdecl fclose(void *);
int __cdecl _dup(int);
int __cdecl _dup2(int, int);
int __cdecl remove(const char *);
size_t __cdecl wcslen(const wchar_t *);
}
static void *crt_stdout() { return __acrt_iob_func(1); }
/* the stack probe MSVC code calls for frames over a page (rax = size; probes each page below rsp) */
__asm__(".globl __chkstk\n__chkstk:\n\tpushq %rcx\n\tpushq %rax\n\tleaq 24(%rsp), %rcx\n"
        "1:\n\tcmpq $0x1000, %rax\n\tjb 2f\n\tsubq $0x1000, %rcx\n\ttestq %rcx, (%rcx)\n\tsubq $0x1000, %rax\n\tjmp 1b\n"
        "2:\n\tsubq %rax, %rcx\n\ttestq %rcx, (%rcx)\n\tpopq %rax\n\tpopq %rcx\n\tret\n");

struct _Mbstatet { unsigned long _Wchar; unsigned short _Byte, _State; };
struct _Ctypevec { unsigned long _Page; const short *_Table; int _Delfl; wchar_t *_LocaleName; };
struct _Cvtvec { unsigned int _Page, _Mbcurmax; int _Isclocale; unsigned char _Isleadbyte[32]; };
struct _Collvec { unsigned int _Page; wchar_t *_LocaleName; };
extern "C" {
char *__cdecl setlocale(int, const char *);
__declspec(dllimport) void *__stdcall CreateThread(void *, size_t, unsigned long (__stdcall *)(void *), void *, unsigned long, unsigned long *);
__declspec(dllimport) _Collvec __cdecl _Getcoll();
__declspec(dllimport) int __cdecl _Getdateorder();
__declspec(dllimport) int __cdecl _Strcoll(const char *, const char *, const char *, const char *, const _Collvec *);
__declspec(dllimport) int __cdecl _Wcscoll(const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *, const _Collvec *);
__declspec(dllimport) size_t __cdecl _Strxfrm(char *, char *, const char *, const char *, const _Collvec *);
__declspec(dllimport) size_t __cdecl _Wcsxfrm(wchar_t *, wchar_t *, const wchar_t *, const wchar_t *, const _Collvec *);
__declspec(dllimport) int __cdecl _Mbrtowc(wchar_t *, const char *, size_t, _Mbstatet *, const _Cvtvec *);
__declspec(dllimport) int __cdecl _Wcrtomb(char *, wchar_t, _Mbstatet *, const _Cvtvec *);
__declspec(dllimport) wchar_t __cdecl _Towupper(wchar_t, const _Ctypevec *);
}
struct _iobuf;
static void test_locale();
static void test_time_get();
static void test_ios_base();
namespace std {
typedef long long streamsize, streamoff;
enum _Uninitialized { _Noinit };
using ::_Mbstatet;
template <class S> class fpos {
public:
    fpos(streamoff o = 0) : _Myoff(o), _Fpos(0), _Mystate() {}
    operator streamoff() const { return _Myoff + _Fpos; }
    streamoff _Myoff; long long _Fpos; S _Mystate;
};
typedef fpos<_Mbstatet> streampos;
template <class E> struct char_traits;
template <> struct char_traits<char> { typedef int int_type; static int eof() { return -1; } };
template <> struct char_traits<wchar_t> { typedef unsigned short int_type; static unsigned short eof() { return 0xFFFF; } };

struct _Crt_new_delete {};
template <class D> struct _Locbase {};
class _Facet_base {
public:
    virtual ~_Facet_base() noexcept {}
    virtual void _Incref() = 0;
    virtual _Facet_base *_Decref() = 0;
};
template <class C> class _Yarn {
public:
    __declspec(dllimport) _Yarn();
    __declspec(dllimport) _Yarn(const C *);
    __declspec(dllimport) ~_Yarn();
    __declspec(dllimport) _Yarn &operator=(const C *);
    __declspec(dllimport) const C *_C_str() const;
    __declspec(dllimport) bool _Empty() const;
private:
    C *_Myptr; C _Nul;
};
struct _Lockit_ { int _Locktype; };
class _Locinfo;
using ::_Ctypevec; using ::_Cvtvec;
class _Locinfo {
public:
    __declspec(dllimport) _Locinfo(const char * = "C");
    __declspec(dllimport) _Locinfo(int, const char *);
    __declspec(dllimport) ~_Locinfo();
    __declspec(dllimport) _Locinfo &_Addcats(int, const char *);
    __declspec(dllimport) const char *_Getname() const;
    __declspec(dllimport) _Cvtvec _Getcvt() const;
    __declspec(dllimport) _Ctypevec _Getctype() const;
    __declspec(dllimport) const char *_Getfalse() const;
    __declspec(dllimport) const char *_Gettrue() const;
    __declspec(dllimport) const char *_Getdays() const;
    __declspec(dllimport) const char *_Getmonths() const;
    __declspec(dllimport) int _Getdateorder() const;
private:
    _Lockit_ _Lock;
    _Yarn<char> _Days, _Months; _Yarn<wchar_t> _W_Days, _W_Months; _Yarn<char> _Oldlocname, _Newlocname;
};
class locale : public _Locbase<int>, public _Crt_new_delete {
public:
    class id {
    public:
        __declspec(dllimport) id(size_t = 0);
        __declspec(dllimport) operator size_t();
        size_t _Id;
    private:
        __declspec(dllimport) static int _Id_cnt;
        friend void ::test_locale();
    };
    class facet : public _Facet_base, public _Crt_new_delete {
    public:
        __declspec(dllimport) static size_t _Getcat(const facet ** = nullptr, const locale * = nullptr);
        __declspec(dllimport) virtual void _Incref() override;
        __declspec(dllimport) virtual _Facet_base *_Decref() override;
        unsigned long refs() const { return _Myrefs; }
    protected:
        __declspec(dllimport) explicit facet(size_t = 0);
        __declspec(dllimport) virtual ~facet() noexcept override;
    private:
        unsigned long _Myrefs;
    };
    class _Locimp : public facet {
    public:
        facet **_Facetvec; size_t _Facetcount; int _Catmask; bool _Xparent; _Yarn<char> _Name;
    private:
        __declspec(dllimport) static _Locimp *_Clocptr;
        friend class locale;
        friend void ::test_locale();
        friend void ::test_time_get();
        __declspec(dllimport) static _Locimp *__cdecl _New_Locimp(bool = false);
        __declspec(dllimport) static _Locimp *__cdecl _New_Locimp(const _Locimp &);
        __declspec(dllimport) static _Locimp *__cdecl _Makeloc(const _Locinfo &, int, _Locimp *, const locale *);
        __declspec(dllimport) void _Addfac(facet *, size_t);
    };
    __declspec(dllimport) static const locale &__cdecl classic();
    __declspec(dllimport) static locale __cdecl global(const locale &);
    __declspec(dllimport) static locale __cdecl empty();
    locale() noexcept : _Ptr(_Init(true)) {}
    locale(const locale &o) noexcept : _Ptr(o._Ptr) { _Ptr->_Incref(); }
    explicit locale(_Locimp *p) : _Ptr(p) {}
    ~locale() noexcept { if (_Ptr) delete _Ptr->_Decref(); }
    locale &operator=(const locale &o) { if (_Ptr != o._Ptr) { o._Ptr->_Incref(); delete _Ptr->_Decref(); _Ptr = o._Ptr; } return *this; }
    const char *c_str() const { return _Ptr ? _Ptr->_Name._C_str() : ""; }
    bool operator==(const locale &o) const { return _Ptr == o._Ptr || (strcmp(c_str(), "*") && !strcmp(c_str(), o.c_str())); }
    const facet *_Getfacet(size_t i) const
    {
        const facet *f = i < _Ptr->_Facetcount ? _Ptr->_Facetvec[i] : nullptr;
        if (f || !_Ptr->_Xparent) return f;
        _Locimp *g = _Getgloballocale();
        return i < g->_Facetcount ? g->_Facetvec[i] : nullptr;
    }
    _Locimp *_Ptr;
private:
    friend void ::test_locale();
    __declspec(dllimport) static _Locimp *__cdecl _Init(bool = false);
    __declspec(dllimport) static _Locimp *__cdecl _Getgloballocale();
};
static_assert(sizeof(locale) == 16, "locale is { 8 bytes of empty bases, _Locimp * }");
/* use_facet as the headers write it */
template <class F> const F &use_facet(const locale &loc)
{
    static const locale::facet *psave;
    const size_t i = F::id;
    const locale::facet *f = loc._Getfacet(i);
    if (!f) {
        F::_Getcat(&psave, &loc);
        const_cast<locale::facet *>(psave)->_Incref();
        f = psave;
    }
    return *static_cast<const F *>(f);
}
struct ctype_base : locale::facet {
    enum { alnum = 0x107, alpha = 0x103, cntrl = 0x20, digit = 4, graph = 0x117, lower = 2, print = 0x1d7, punct = 0x10, space = 0x48, upper = 1, xdigit = 0x80, blank = 0x48 };
    __declspec(dllimport) ctype_base(size_t = 0);
    __declspec(dllimport) ~ctype_base() noexcept;
};
template <class E> class ctype;
template <> class ctype<char> : public ctype_base {
public:
    __declspec(dllimport) static locale::id id;
    __declspec(dllimport) static size_t __cdecl _Getcat(const locale::facet ** = nullptr, const locale * = nullptr);
    __declspec(dllimport) explicit ctype(const short * = nullptr, bool = false, size_t = 0);
    __declspec(dllimport) bool is(short, char) const;
    __declspec(dllimport) const char *is(const char *, const char *, short *) const;
    __declspec(dllimport) const char *scan_is(short, const char *, const char *) const;
    __declspec(dllimport) const char *scan_not(short, const char *, const char *) const;
    __declspec(dllimport) char tolower(char) const;
    __declspec(dllimport) const char *tolower(char *, const char *) const;
    __declspec(dllimport) char toupper(char) const;
    __declspec(dllimport) const char *toupper(char *, const char *) const;
    __declspec(dllimport) char widen(char) const;
    __declspec(dllimport) const char *widen(const char *, const char *, char *) const;
    __declspec(dllimport) char narrow(char, char = '\0') const;
    __declspec(dllimport) const char *narrow(const char *, const char *, char, char *) const;
    __declspec(dllimport) const short *table() const noexcept;
    __declspec(dllimport) static const short *__cdecl classic_table() noexcept;
    __declspec(dllimport) static const size_t table_size;
protected:
    __declspec(dllimport) virtual ~ctype() noexcept;
    __declspec(dllimport) virtual char do_tolower(char) const;
    __declspec(dllimport) virtual const char *do_tolower(char *, const char *) const;
    __declspec(dllimport) virtual char do_toupper(char) const;
    __declspec(dllimport) virtual const char *do_toupper(char *, const char *) const;
    __declspec(dllimport) virtual char do_widen(char) const;
    __declspec(dllimport) virtual const char *do_widen(const char *, const char *, char *) const;
    __declspec(dllimport) virtual char do_narrow(char, char) const;
    __declspec(dllimport) virtual const char *do_narrow(const char *, const char *, char, char *) const;
public:
    _Ctypevec _Ctype;
};
template <> class ctype<wchar_t> : public ctype_base {
public:
    __declspec(dllimport) static locale::id id;
    __declspec(dllimport) static size_t __cdecl _Getcat(const locale::facet ** = nullptr, const locale * = nullptr);
    __declspec(dllimport) explicit ctype(size_t = 0);
    __declspec(dllimport) bool is(short, wchar_t) const;
    __declspec(dllimport) const wchar_t *scan_not(short, const wchar_t *, const wchar_t *) const;
    __declspec(dllimport) wchar_t tolower(wchar_t) const;
    __declspec(dllimport) wchar_t toupper(wchar_t) const;
    __declspec(dllimport) wchar_t widen(char) const;
    __declspec(dllimport) char narrow(wchar_t, char = '\0') const;
protected:
    __declspec(dllimport) virtual ~ctype() noexcept;
    __declspec(dllimport) virtual bool do_is(short, wchar_t) const;
    __declspec(dllimport) virtual const wchar_t *do_is(const wchar_t *, const wchar_t *, short *) const;
    __declspec(dllimport) virtual const wchar_t *do_scan_is(short, const wchar_t *, const wchar_t *) const;
    __declspec(dllimport) virtual const wchar_t *do_scan_not(short, const wchar_t *, const wchar_t *) const;
    __declspec(dllimport) virtual wchar_t do_tolower(wchar_t) const;
    __declspec(dllimport) virtual const wchar_t *do_tolower(wchar_t *, const wchar_t *) const;
    __declspec(dllimport) virtual wchar_t do_toupper(wchar_t) const;
    __declspec(dllimport) virtual const wchar_t *do_toupper(wchar_t *, const wchar_t *) const;
    __declspec(dllimport) virtual wchar_t do_widen(char) const;
    __declspec(dllimport) virtual const char *do_widen(const char *, const char *, wchar_t *) const;
    __declspec(dllimport) virtual char do_narrow(wchar_t, char) const;
    __declspec(dllimport) virtual const wchar_t *do_narrow(const wchar_t *, const wchar_t *, char, char *) const;
};
class codecvt_base : public locale::facet {
public:
    enum { ok, partial, error, noconv };
    __declspec(dllimport) codecvt_base(size_t = 0);
    __declspec(dllimport) bool always_noconv() const noexcept;
    __declspec(dllimport) int max_length() const noexcept;
    __declspec(dllimport) int encoding() const noexcept;
    __declspec(dllimport) ~codecvt_base() noexcept;
protected:
    __declspec(dllimport) virtual bool do_always_noconv() const noexcept;
    __declspec(dllimport) virtual int do_max_length() const noexcept;
    __declspec(dllimport) virtual int do_encoding() const noexcept;
};
template <class I, class X, class S> class codecvt;
template <> class codecvt<char, char, _Mbstatet> : public codecvt_base {
public:
    __declspec(dllimport) static locale::id id;
    __declspec(dllimport) static size_t __cdecl _Getcat(const locale::facet ** = nullptr, const locale * = nullptr);
    __declspec(dllimport) int in(_Mbstatet &, const char *, const char *, const char *&, char *, char *, char *&) const;
    __declspec(dllimport) int length(_Mbstatet &, const char *, const char *, size_t) const;
};
template <> class codecvt<wchar_t, char, _Mbstatet> : public codecvt_base {
public:
    __declspec(dllimport) static locale::id id;
    __declspec(dllimport) static size_t __cdecl _Getcat(const locale::facet ** = nullptr, const locale * = nullptr);
    __declspec(dllimport) int in(_Mbstatet &, const char *, const char *, const char *&, wchar_t *, wchar_t *, wchar_t *&) const;
    __declspec(dllimport) int out(_Mbstatet &, const wchar_t *, const wchar_t *, const wchar_t *&, char *, char *, char *&) const;
    __declspec(dllimport) int length(_Mbstatet &, const char *, const char *, size_t) const;
};
template <class E> class numpunct { public: __declspec(dllimport) static locale::id id; };

/* <xiosbase>: MSVC lays out the stream classes with a vtordisp before their virtual base (the
 * vbtables of msvcp140 say so: basic_ios at 16 in basic_ostream on x64) */
#pragma vtordisp(push, 2)
template <class D> class _Iosb {};
class ios_base : public _Iosb<int> {
public:
    enum { skipws = 1, unitbuf = 2, uppercase = 4, showbase = 8, showpoint = 0x10, showpos = 0x20, left = 0x40, right = 0x80, internal = 0x100,
           dec = 0x200, oct = 0x400, hex = 0x800, scientific = 0x1000, fixed = 0x2000, hexfloat = 0x3000, boolalpha = 0x4000,
           adjustfield = 0x1c0, basefield = 0xe00, floatfield = 0x3000 };
    enum { goodbit = 0, eofbit = 1, failbit = 2, badbit = 4 };
    enum { in = 1, out = 2, ate = 4, app = 8, trunc = 0x10, binary = 0x20 };
    enum { beg = 0, cur = 1, end = 2 };
    enum event { erase_event, imbue_event, copyfmt_event };
    typedef void (__cdecl *event_callback)(event, ios_base &, int);
    class failure : public system_error {};
    class Init { public: __declspec(dllimport) Init(); __declspec(dllimport) ~Init(); private: __declspec(dllimport) static int _Init_cnt; friend void ::test_ios_base(); };
    __declspec(dllimport) bool good() const;
    __declspec(dllimport) bool eof() const;
    __declspec(dllimport) bool fail() const;
    __declspec(dllimport) bool bad() const;
    __declspec(dllimport) int rdstate() const;
    __declspec(dllimport) void clear(int, bool);
    __declspec(dllimport) void clear(int);
    __declspec(dllimport) void setstate(int);
    __declspec(dllimport) int exceptions() const;
    __declspec(dllimport) void exceptions(int);
    __declspec(dllimport) int flags() const;
    __declspec(dllimport) int flags(int);
    __declspec(dllimport) int setf(int);
    __declspec(dllimport) int setf(int, int);
    __declspec(dllimport) void unsetf(int);
    __declspec(dllimport) streamsize precision() const;
    __declspec(dllimport) streamsize precision(streamsize);
    __declspec(dllimport) streamsize width() const;
    __declspec(dllimport) streamsize width(streamsize);
    __declspec(dllimport) locale getloc() const;
    __declspec(dllimport) locale imbue(const locale &);
    __declspec(dllimport) static int __cdecl xalloc();
    __declspec(dllimport) long &iword(int);
    __declspec(dllimport) void *&pword(int);
    __declspec(dllimport) void register_callback(event_callback, int);
    __declspec(dllimport) ios_base &copyfmt(const ios_base &);
    __declspec(dllimport) static bool __cdecl sync_with_stdio(bool = true);
    __declspec(dllimport) void swap(ios_base &);
    __declspec(dllimport) explicit operator bool() const;
    __declspec(dllimport) bool operator!() const;
    __declspec(dllimport) virtual ~ios_base() noexcept;
protected:
    __declspec(dllimport) ios_base();
public:
    size_t _Stdstr;
    int _Mystate, _Except, _Fmtfl;
    streamsize _Prec, _Wide;
    void *_Arr, *_Calls;
    locale *_Ploc;
};
static_assert(sizeof(ios_base) == 72, "ios_base layout");

template <class E, class T> class basic_ostream;
template <class E, class T> class basic_streambuf {
public:
    typedef typename T::int_type int_type;
    __declspec(dllimport) virtual ~basic_streambuf() noexcept;
    __declspec(dllimport) streamsize sputn(const E *, streamsize);
    __declspec(dllimport) int_type sputc(E);
    __declspec(dllimport) int_type sgetc();
    __declspec(dllimport) int_type sbumpc();
    __declspec(dllimport) int_type snextc();
    __declspec(dllimport) streamsize sgetn(E *, streamsize);
    __declspec(dllimport) int_type sputbackc(E);
    __declspec(dllimport) int_type sungetc();
    __declspec(dllimport) void stossc();
    __declspec(dllimport) streamsize in_avail();
    __declspec(dllimport) int pubsync();
    __declspec(dllimport) streampos pubseekoff(streamoff, int, int = 3);
    __declspec(dllimport) streampos pubseekpos(streampos, int = 3);
    __declspec(dllimport) basic_streambuf *pubsetbuf(E *, streamsize);
    __declspec(dllimport) locale getloc() const;
    __declspec(dllimport) locale pubimbue(const locale &);
    __declspec(dllimport) virtual void _Lock();
    __declspec(dllimport) virtual void _Unlock();
protected:
    __declspec(dllimport) basic_streambuf();
    __declspec(dllimport) E *eback() const;
    __declspec(dllimport) E *gptr() const;
    __declspec(dllimport) E *egptr() const;
    __declspec(dllimport) E *pbase() const;
    __declspec(dllimport) E *pptr() const;
    __declspec(dllimport) E *epptr() const;
    __declspec(dllimport) void gbump(int);
    __declspec(dllimport) void pbump(int);
    __declspec(dllimport) void setg(E *, E *, E *);
    __declspec(dllimport) void setp(E *, E *);
    __declspec(dllimport) void setp(E *, E *, E *);
    __declspec(dllimport) streamsize _Gnavail() const;
    __declspec(dllimport) streamsize _Pnavail() const;
    __declspec(dllimport) virtual int_type overflow(int_type = T::eof());
    __declspec(dllimport) virtual int_type pbackfail(int_type = T::eof());
    __declspec(dllimport) virtual streamsize showmanyc();
    __declspec(dllimport) virtual int_type underflow();
    __declspec(dllimport) virtual int_type uflow();
    __declspec(dllimport) virtual streamsize xsgetn(E *, streamsize);
    __declspec(dllimport) virtual streamsize xsputn(const E *, streamsize);
    __declspec(dllimport) virtual streampos seekoff(streamoff, int, int = 3);
    __declspec(dllimport) virtual streampos seekpos(streampos, int = 3);
    __declspec(dllimport) virtual basic_streambuf *setbuf(E *, streamsize);
    __declspec(dllimport) virtual int sync();
    __declspec(dllimport) virtual void imbue(const locale &);
private:
    E *_Gfirst, *_Pfirst, **_IGfirst, **_IPfirst, *_Gnext, *_Pnext, **_IGnext, **_IPnext;
    int _Gcount, _Pcount, *_IGcount, *_IPcount;
    locale *_Plocale;
};
template <class E, class T> class basic_ios : public ios_base {
public:
    __declspec(dllimport) explicit basic_ios(basic_streambuf<E, T> *);
    __declspec(dllimport) virtual ~basic_ios() noexcept;
    __declspec(dllimport) void clear(int = 0, bool = false);
    __declspec(dllimport) void setstate(int, bool = false);
    __declspec(dllimport) basic_ios &copyfmt(const basic_ios &);
    __declspec(dllimport) basic_ostream<E, T> *tie() const;
    __declspec(dllimport) basic_ostream<E, T> *tie(basic_ostream<E, T> *);
    __declspec(dllimport) basic_streambuf<E, T> *rdbuf() const;
    __declspec(dllimport) basic_streambuf<E, T> *rdbuf(basic_streambuf<E, T> *);
    __declspec(dllimport) locale imbue(const locale &);
    __declspec(dllimport) E fill() const;
    __declspec(dllimport) E fill(E);
    __declspec(dllimport) char narrow(E, char = '\0') const;
    __declspec(dllimport) E widen(char) const;
protected:
    __declspec(dllimport) basic_ios();
public:
    basic_streambuf<E, T> *_Mystrbuf; basic_ostream<E, T> *_Tiestr; E _Fillch;
};
template <class E, class T> class basic_ostream : virtual public basic_ios<E, T> {
public:
    __declspec(dllimport) explicit basic_ostream(basic_streambuf<E, T> *, bool = false);
    __declspec(dllimport) virtual ~basic_ostream() noexcept;
    __declspec(dllimport) basic_ostream &operator<<(short);
    __declspec(dllimport) basic_ostream &operator<<(unsigned short);
    __declspec(dllimport) basic_ostream &operator<<(int);
    __declspec(dllimport) basic_ostream &operator<<(unsigned int);
    __declspec(dllimport) basic_ostream &operator<<(long);
    __declspec(dllimport) basic_ostream &operator<<(unsigned long);
    __declspec(dllimport) basic_ostream &operator<<(long long);
    __declspec(dllimport) basic_ostream &operator<<(unsigned long long);
    __declspec(dllimport) basic_ostream &operator<<(float);
    __declspec(dllimport) basic_ostream &operator<<(double);
    __declspec(dllimport) basic_ostream &operator<<(long double);
    __declspec(dllimport) basic_ostream &operator<<(bool);
    __declspec(dllimport) basic_ostream &operator<<(const void *);
    __declspec(dllimport) basic_ostream &operator<<(basic_ostream &(__cdecl *)(basic_ostream &));
    __declspec(dllimport) basic_ostream &operator<<(ios_base &(__cdecl *)(ios_base &));
    __declspec(dllimport) basic_ostream &operator<<(basic_streambuf<E, T> *);
    __declspec(dllimport) basic_ostream &put(E);
    __declspec(dllimport) basic_ostream &write(const E *, streamsize);
    __declspec(dllimport) basic_ostream &flush();
    __declspec(dllimport) basic_ostream &seekp(streampos);
    __declspec(dllimport) basic_ostream &seekp(streamoff, int);
    __declspec(dllimport) streampos tellp();
};
template <class E, class T> class basic_istream : virtual public basic_ios<E, T> {
public:
    typedef typename T::int_type int_type;
    __declspec(dllimport) explicit basic_istream(basic_streambuf<E, T> *, bool = false);
    __declspec(dllimport) virtual ~basic_istream() noexcept;
    __declspec(dllimport) basic_istream &operator>>(short &);
    __declspec(dllimport) basic_istream &operator>>(int &);
    __declspec(dllimport) basic_istream &operator>>(unsigned int &);
    __declspec(dllimport) basic_istream &operator>>(long &);
    __declspec(dllimport) basic_istream &operator>>(long long &);
    __declspec(dllimport) basic_istream &operator>>(unsigned long long &);
    __declspec(dllimport) basic_istream &operator>>(float &);
    __declspec(dllimport) basic_istream &operator>>(double &);
    __declspec(dllimport) basic_istream &operator>>(bool &);
    __declspec(dllimport) basic_istream &operator>>(void *&);
    __declspec(dllimport) basic_istream &operator>>(ios_base &(__cdecl *)(ios_base &));
    __declspec(dllimport) int_type get();
    __declspec(dllimport) basic_istream &get(E &);
    __declspec(dllimport) basic_istream &get(E *, streamsize, E);
    __declspec(dllimport) basic_istream &getline(E *, streamsize);
    __declspec(dllimport) basic_istream &getline(E *, streamsize, E);
    __declspec(dllimport) basic_istream &ignore(streamsize = 1, int_type = T::eof());
    __declspec(dllimport) int_type peek();
    __declspec(dllimport) basic_istream &read(E *, streamsize);
    __declspec(dllimport) streamsize readsome(E *, streamsize);
    __declspec(dllimport) basic_istream &putback(E);
    __declspec(dllimport) basic_istream &unget();
    __declspec(dllimport) streamsize gcount() const;
    __declspec(dllimport) int sync();
    __declspec(dllimport) basic_istream &seekg(streamoff, int);
    __declspec(dllimport) streampos tellg();
    streamsize _Chcount;
};
template <class E, class T> class basic_iostream : public basic_istream<E, T>, public basic_ostream<E, T> {
public:
    __declspec(dllimport) explicit basic_iostream(basic_streambuf<E, T> *);
    __declspec(dllimport) virtual ~basic_iostream() noexcept;
};
#pragma vtordisp(pop)
typedef basic_streambuf<char, char_traits<char>> streambuf;
typedef basic_ostream<char, char_traits<char>> ostream;
typedef basic_istream<char, char_traits<char>> istream;
typedef basic_iostream<char, char_traits<char>> iostream;
typedef basic_ostream<wchar_t, char_traits<wchar_t>> wostream;
__declspec(dllimport) extern ostream cout, cerr, clog;
__declspec(dllimport) extern istream cin;
__declspec(dllimport) extern wostream wcout;
__declspec(dllimport) _iobuf *__cdecl _Fiopen(const char *, int, int);
} // namespace std
static_assert(sizeof(std::ostream) == 16 + 96 && sizeof(std::istream) == 24 + 96 && sizeof(std::iostream) == 32 + 96, "MSVC layouts with vtordisp");

/* the manipulators (header code) */
static std::ios_base &__cdecl hex_(std::ios_base &s) { s.setf(std::ios_base::hex, std::ios_base::basefield); return s; }
static std::ios_base &__cdecl boolalpha_(std::ios_base &s) { s.setf(std::ios_base::boolalpha); return s; }
static std::ostream &__cdecl endl_(std::ostream &os) { os.put('\n'); os.flush(); return os; }

/* a stream buffer of the program's: a fixed array for output, a string for input */
struct test_buf : std::streambuf {
    char out[256]; char in[256];
    int syncs = 0, overflows = 0, seeks = 0;
    bool full = false;
    test_buf(const char *input = "")
    {
        memset(out, 0, sizeof out);
        size_t n = strlen(input); memcpy(in, input, n);
        setp(out, out + sizeof out - 1);
        setg(in, in, in + n);
    }
    void reset() { memset(out, 0, sizeof out); setp(out, out + sizeof out - 1); }
    void full_buffer() { setp(out, out); }
    int_type overflow(int_type c) override { overflows++; return -1; }
    int sync() override { syncs++; return 0; }
    std::streampos seekoff(std::streamoff off, int way, int which) override { seeks++; return std::streampos(off + 1000 * way + 100 * which); }
};
struct wtest_buf : std::basic_streambuf<wchar_t, std::char_traits<wchar_t>> {
    wchar_t out[128];
    wtest_buf() { memset(out, 0, sizeof out); setp(out, out + 127); }
};
/* a stream class of the program's: constructs the virtual base itself (basic_ostream gets flag 0) */
struct my_ostream : std::ostream {
    test_buf buf;
    my_ostream() : std::ostream(&buf) {}
};
#define OUT(b) (b).out

static volatile int other_saw_c;
static unsigned long __stdcall locale_thread(void *) { other_saw_c = !strcmp(setlocale(0, nullptr), "C"); return 0; }
static void test_locale()
{
    using std::locale;
    const locale &c = locale::classic();
    CHECK(!strcmp(c.c_str(), "C") && c._Ptr == locale::_Locimp::_Clocptr && c._Ptr->_Catmask == 0x3f);
    locale g;                                             /* the global locale: classic until changed */
    CHECK(g == c);
    unsigned long refs = g._Ptr->refs();
    { locale copy(g); CHECK(g._Ptr->refs() == refs + 1); }
    CHECK(g._Ptr->refs() == refs);
    locale e = locale::empty();
    CHECK(e._Ptr->_Xparent && e._Ptr->_Facetcount == 0 && !strcmp(e.c_str(), "*"));
    /* ids: numbered on first use from the shared counter */
    locale::id fresh;
    int before = locale::id::_Id_cnt;
    size_t v = fresh;
    CHECK(v == (size_t)before + 1 && locale::id::_Id_cnt == before + 1 && (size_t)fresh == v);
    locale::id preset(77);
    CHECK((size_t)preset == 77);
    /* _Locinfo: only "C" (and "") are known */
    {
        std::_Locinfo li("C");
        CHECK(!strcmp(li._Getname(), "C") && !strcmp(li._Gettrue(), "true") && !strcmp(li._Getfalse(), "false"));
        CHECK(strstr(li._Getdays(), ":Sun:Sunday:") == li._Getdays() && strstr(li._Getmonths(), ":Dec:December") != nullptr);
        CHECK(li._Getdateorder() == 2);
        std::_Cvtvec cv = li._Getcvt();
        CHECK(cv._Mbcurmax == 1 && cv._Isclocale == 1);
        std::_Ctypevec ct = li._Getctype();
        CHECK(ct._Table && (ct._Table['A'] & 1) && (ct._Table['7'] & 4) && ct._Delfl == 1);
        free((void *)ct._Table);
        li._Addcats(4, "C");
        CHECK(!strcmp(li._Getname(), "C"));
        li._Addcats(4, "German");                         /* monetary from another locale: a composite name */
        CHECK_B(!strcmp(li._Getname(), "LC_COLLATE=C;LC_CTYPE=C;LC_MONETARY=German_Germany.1252;LC_NUMERIC=C;LC_TIME=C"));
        li._Addcats(4, "Klingon");                        /* an unknown name poisons it */
        CHECK(!strcmp(li._Getname(), "*"));
    }
    { std::_Locinfo bad("Klingon_Qo'noS.1252"); CHECK(!strcmp(bad._Getname(), "*")); }   /* the headers throw "bad locale name" */
    { std::_Locinfo user(""); CHECK(!strcmp(user._Getname(), "English_United States.1252")); }   /* TITANIA_LOCALE=en-US: its ANSI code page (bug: .utf8) */
    /* a named locale: _Locinfo switches this thread's C runtime locale until it goes */
    {
        std::_Locinfo de("de-DE");
        CHECK(!strcmp(de._Getname(), "de-DE") && !strcmp(setlocale(0, nullptr), "de-DE"));
        CHECK(strstr(de._Getdays(), ":Sonntag:") && strstr(de._Getmonths(), ":M\xe4rz") && de._Getdateorder() == 1 && _Getdateorder() == 1);
        void *t = CreateThread(nullptr, 0, locale_thread, nullptr, 0, nullptr);
        WaitForSingleObject(t, 0xFFFFFFFF); CloseHandle(t);
        CHECK_B(other_saw_c);                                /* other threads keep their locale */
        std::_Cvtvec cv = de._Getcvt();
        /* "de-DE" without a code page: its ANSI code page, 1252, as Windows (bug: UTF-8) */
        CHECK(cv._Page == 1252 && cv._Mbcurmax == 1 && cv._Isclocale == 0);
        CHECK_B(!(cv._Isleadbyte[0xC3 >> 3] & (1 << (0xC3 & 7))));
        _Mbstatet st = {}; wchar_t w = 0; char mb[4];
        CHECK(_Mbrtowc(&w, "\xe4", 1, &st, &cv) == 1 && w == 0xe4);
        CHECK_B(_Mbrtowc(&w, "\x80", 1, &st, &cv) == 1 && w == 0x20ac);
        CHECK(_Wcrtomb(mb, 0x20ac, &st, &cv) == 1 && (unsigned char)mb[0] == 0x80);
        std::_Ctypevec ct = de._Getctype();
        CHECK(ct._Page == 1252 && _Towupper(0xe9, &ct) == 0xc9 && _Towupper('q', &ct) == 'Q');
        free((void *)ct._Table); free(ct._LocaleName);
        _Collvec co = _Getcoll();
        CHECK(co._LocaleName && co._LocaleName[0] == 'd' && co._LocaleName[2] == '-');
        const char *a = "a", *B = "B", *ae = "\xe4", *b = "b";
        CHECK(_Strcoll(a, a + 1, B, B + 1, &co) < 0 && _Strcoll(ae, ae + 1, b, b + 1, &co) < 0);
        static const wchar_t wae[] = L"\x00e4", wb[] = L"b", wapple[] = L"apple";
        CHECK(_Wcscoll(wae, wae + 1, wb, wb + 1, &co) < 0);
        _Collvec cc = { 0, nullptr };
        CHECK(_Strcoll(a, a + 1, B, B + 1, &cc) > 0);     /* "C": by code unit */
        char k1[64], k2[64]; const char *s1 = "apple", *s2 = "Banana";
        size_t n1 = _Strxfrm(k1, k1 + 64, s1, s1 + 5, &co), n2 = _Strxfrm(k2, k2 + 64, s2, s2 + 6, &co);
        CHECK(n1 > 5 && n1 < 64 && n2 < 64 && !k1[n1 - 1] && strcmp(k1, k2) < 0 && _Strxfrm(k1, k1 + 2, s1, s1 + 5, &co) == n1);
        wchar_t wk[64]; CHECK(_Wcsxfrm(wk, wk + 64, wapple, wapple + 5, &co) == n1 && wk[0] == (unsigned char)k1[0]);
        CHECK(_Strxfrm(k1, k1 + 64, s1, s1 + 5, &cc) == 5 && !memcmp(k1, "apple", 5));
        free(co._LocaleName);
    }
    CHECK(!strcmp(setlocale(0, nullptr), "C"));            /* restored */
    {
        /* std::locale("de-DE") as the headers build it */
        locale::_Locimp *imp = locale::_Locimp::_New_Locimp(false);
        { std::_Locinfo li("de-DE"); locale::_Locimp::_Makeloc(li, 0x3f, imp, nullptr); }
        locale de(imp);
        CHECK(!strcmp(de.c_str(), "de-DE") && de._Getfacet(std::numpunct<char>::id) != nullptr);
        const std::ctype<wchar_t> &wct = std::use_facet<std::ctype<wchar_t>>(de);
        CHECK(wct.toupper(0xe9) == 0xc9 && wct.toupper(L'a') == L'A');
        CHECK(std::use_facet<std::ctype<wchar_t>>(locale::classic()).toupper(0xe9) == 0xe9);   /* "C": ASCII only */
    }
    { std::_Locinfo cat(2, "C"); CHECK(!strcmp(cat._Getname(), "C")); }
    /* locale(const char *) as the headers build it: a fresh _Locimp filled by _Makeloc */
    {
        locale::_Locimp *imp = locale::_Locimp::_New_Locimp(false);
        std::_Locinfo li("C");
        locale::_Locimp::_Makeloc(li, 0x3f, imp, nullptr);
        locale named(imp);
        CHECK(!strcmp(named.c_str(), "C") && named._Ptr->_Catmask == 0x3f && named == c);
        const std::ctype<char> &ct = std::use_facet<std::ctype<char>>(named);
        CHECK(named._Getfacet(std::ctype<char>::id) == &ct && ct.toupper('q') == 'Q');
        const std::codecvt<wchar_t, char, std::_Mbstatet> &cvt = std::use_facet<std::codecvt<wchar_t, char, std::_Mbstatet>>(named);
        CHECK(named._Getfacet(std::codecvt<wchar_t, char, std::_Mbstatet>::id) == &cvt && !cvt.always_noconv());
        CHECK(named._Getfacet(std::numpunct<char>::id) != nullptr);
        locale old = locale::global(named);               /* the global locale follows */
        CHECK(old._Ptr == c._Ptr);
        locale now;
        CHECK(now._Ptr == named._Ptr);
        locale back = locale::global(old);
        CHECK(back._Ptr == named._Ptr);
        locale::_Locimp *copy = locale::_Locimp::_New_Locimp(*named._Ptr);   /* copies share the facets */
        CHECK(copy->_Facetcount == named._Ptr->_Facetcount && copy->_Facetvec[std::ctype<char>::id] == &ct);
        locale lc(copy);
    }
    /* _Addfac replaces a facet and keeps references right */
    {
        locale::_Locimp *imp = locale::_Locimp::_New_Locimp(false);
        locale l(imp);
        const std::locale::facet *f1 = nullptr, *f2 = nullptr;
        std::ctype<char>::_Getcat(&f1, &c);
        std::ctype<char>::_Getcat(&f2, &c);
        CHECK(f1 && f2 && f1 != f2);
        imp->_Addfac(const_cast<std::locale::facet *>(f1), 5);
        CHECK(imp->_Facetcount >= 6 && imp->_Facetvec[5] == f1 && f1->refs() == 1);
        imp->_Addfac(const_cast<std::locale::facet *>(f2), 5);   /* f1 is released (deleted) */
        CHECK(imp->_Facetvec[5] == f2 && f2->refs() == 1);
    }
    std::_Yarn<char> y("text");
    CHECK(!strcmp(y._C_str(), "text") && !y._Empty());
    y = (const char *)nullptr;
    CHECK(y._Empty() && !strcmp(y._C_str(), ""));
}

/* a ctype of the program's that overrides do_toupper: the public toupper must reach it (vftable order) */
struct shout_ctype : std::ctype<char> {
    char do_toupper(char c) const override { return c == 'x' ? '!' : std::ctype<char>::do_toupper(c); }
};
static void test_ctype()
{
    using std::locale;
    const locale &c = locale::classic();
    const std::ctype<char> &ct = std::use_facet<std::ctype<char>>(c);
    CHECK(ct.is(std::ctype_base::upper, 'A') && !ct.is(std::ctype_base::upper, 'a') && ct.is(std::ctype_base::space, ' '));
    CHECK(ct.is(std::ctype_base::digit, '5') && !ct.is(std::ctype_base::alpha, '5') && ct.is(std::ctype_base::xdigit, 'f'));
    CHECK(!ct.is(std::ctype_base::alpha, (char)0xE9));    /* "C" locale: no letters above ASCII */
    const char s[] = "ab 12";
    short masks[5];
    CHECK(ct.is(s, s + 5, masks) == s + 5 && (masks[0] & std::ctype_base::lower) && (masks[2] & std::ctype_base::space) && (masks[3] & std::ctype_base::digit));
    CHECK(ct.scan_is(std::ctype_base::digit, s, s + 5) == s + 3 && ct.scan_not(std::ctype_base::alpha, s, s + 5) == s + 2);
    CHECK(ct.scan_is(std::ctype_base::punct, s, s + 5) == s + 5);   /* not found: the end */
    CHECK(ct.tolower('Q') == 'q' && ct.toupper('q') == 'Q' && ct.toupper('1') == '1' && ct.tolower((char)0xC9) == (char)0xC9);
    char buf[] = "MiXeD";
    CHECK(ct.tolower(buf, buf + 5) == buf + 5 && !strcmp(buf, "mixed"));
    CHECK(ct.toupper(buf, buf + 5) == buf + 5 && !strcmp(buf, "MIXED"));
    CHECK(ct.widen('z') == 'z' && ct.narrow('z', '?') == 'z');
    char w[3];
    CHECK(ct.widen("xy", "xy" + 2, w) == "xy" + 2 && w[0] == 'x' && w[1] == 'y');
    CHECK(ct.table() == ct._Ctype._Table && std::ctype<char>::table_size == 256);
    CHECK(std::ctype<char>::classic_table() != nullptr && (std::ctype<char>::classic_table()['Z'] & 1));
    {
        shout_ctype sc;
        CHECK(sc.toupper('x') == '!' && sc.toupper('y') == 'Y');
        char t[] = "xy";
        CHECK(sc.toupper(t, t + 2) == t + 2 && !strcmp(t, "XY"));   /* the range form is not overridden */
    }
    {
        static short table[256];
        table['q'] = std::ctype_base::upper;
        struct own_ctype : std::ctype<char> { own_ctype(const short *t) : std::ctype<char>(t, false, 1) {} };
        own_ctype own(table);                             /* a program's table */
        CHECK(own.table() == table && own.is(std::ctype_base::upper, 'q') && !own.is(std::ctype_base::upper, 'A'));
    }
    const std::ctype<wchar_t> &wc = std::use_facet<std::ctype<wchar_t>>(c);
    CHECK(wc.is(std::ctype_base::alpha, L'é') && wc.is(std::ctype_base::upper, L'É') && wc.is(std::ctype_base::digit, L'3'));
    CHECK(!wc.is(std::ctype_base::alpha, L'3') && wc.is(std::ctype_base::space, L' '));
    CHECK(wc.toupper(L'a') == L'A' && wc.tolower(L'É') == L'É');   /* case mapping is ASCII-only in "C" */
    CHECK(wc.widen('a') == L'a' && wc.widen((char)0xE9) == L'é');
    CHECK(wc.narrow(L'a', '?') == 'a' && wc.narrow(L'é', '?') == (char)0xE9 && wc.narrow(L'☺', '?') == '?');
    const wchar_t ws[] = L"ab1";
    CHECK(wc.scan_not(std::ctype_base::alpha, ws, ws + 3) == ws + 2);
}

static void test_codecvt()
{
    const std::locale &c = std::locale::classic();
    std::_Mbstatet st = {};
    const std::codecvt<char, char, std::_Mbstatet> &cc = std::use_facet<std::codecvt<char, char, std::_Mbstatet>>(c);
    CHECK(cc.always_noconv() && cc.max_length() == 1 && cc.encoding() == 1);
    const char src[] = "abc"; const char *mid1; char dst[4]; char *mid2;
    CHECK(cc.in(st, src, src + 3, mid1, dst, dst + 4, mid2) == std::codecvt_base::noconv && mid1 == src && mid2 == dst);
    CHECK(cc.length(st, src, src + 3, 2) == 2 && cc.length(st, src, src + 3, 9) == 3);
    const std::codecvt<wchar_t, char, std::_Mbstatet> &wc = std::use_facet<std::codecvt<wchar_t, char, std::_Mbstatet>>(c);
    CHECK(!wc.always_noconv() && wc.max_length() == 1 && wc.encoding() == 1);
    const wchar_t ws[] = L"aéz"; const wchar_t *wmid; char out[8]; char *omid;
    CHECK(wc.out(st, ws, ws + 3, wmid, out, out + 8, omid) == std::codecvt_base::ok && wmid == ws + 3 && omid == out + 3 && (unsigned char)out[1] == 0xE9);
    const wchar_t smile[] = L"a☺";
    CHECK(wc.out(st, smile, smile + 2, wmid, out, out + 8, omid) == std::codecvt_base::error && wmid == smile + 1 && omid == out + 1);
    CHECK(wc.out(st, ws, ws + 3, wmid, out, out + 2, omid) == std::codecvt_base::partial && wmid == ws + 2);   /* no room */
    const char bytes[] = "x\xe9y"; const char *bmid; wchar_t win[4]; wchar_t *wout;
    CHECK(wc.in(st, bytes, bytes + 3, bmid, win, win + 4, wout) == std::codecvt_base::ok && bmid == bytes + 3 && wout == win + 3 && win[1] == L'é');
    CHECK(wc.length(st, bytes, bytes + 3, 2) == 2);
}

static int callback_events[3];
static void __cdecl ios_callback(std::ios_base::event ev, std::ios_base &, int idx) { if (idx == 7) callback_events[ev]++; }
static void test_ios_base()
{
    test_buf b;
    std::ostream os(&b);
    CHECK(os.good() && os.flags() == (std::ios_base::skipws | std::ios_base::dec) && os.precision() == 6 && os.width() == 0);
    CHECK(os.rdbuf() == &b && os.tie() == nullptr && os.fill() == ' ' && os.exceptions() == 0);
    CHECK(os.setf(std::ios_base::hex, std::ios_base::basefield) == (std::ios_base::skipws | std::ios_base::dec));
    CHECK((os.flags() & std::ios_base::basefield) == std::ios_base::hex);
    os.unsetf(std::ios_base::skipws);
    CHECK(!(os.flags() & std::ios_base::skipws));
    CHECK(os.flags(0x7fffff) == std::ios_base::hex && os.flags() == 0xffff);   /* only the format bits */
    os.flags(std::ios_base::dec);
    CHECK(os.precision(3) == 6 && os.precision() == 3 && os.width(9) == 0 && os.width() == 9);
    os.width(0); os.precision(6);
    int idx = std::ios_base::xalloc(), idx2 = std::ios_base::xalloc();
    CHECK(idx2 == idx + 1);
    os.iword(idx) = 42;
    os.pword(idx2) = &b;
    CHECK(os.iword(idx) == 42 && os.pword(idx2) == &b && os.iword(idx2) == 0 && os.pword(idx) == nullptr);
    os.register_callback(ios_callback, 7);
    {
        std::locale l = std::locale::classic();
        std::locale old = os.imbue(l);
        CHECK(callback_events[std::ios_base::imbue_event] == 1 && old == l);
    }
    test_buf b2;
    std::ostream other(&b2);
    other.precision(11); other.fill('*');
    os.copyfmt(other);                                    /* fill, format, callbacks of 'other' (none) */
    CHECK(os.precision() == 11 && os.fill() == '*' && callback_events[std::ios_base::erase_event] == 1);
    CHECK(os.iword(idx) == 0);                            /* other's arrays */
    other.iword(idx) = 5;
    other.register_callback(ios_callback, 7);
    os.copyfmt(other);
    CHECK(os.iword(idx) == 5 && callback_events[std::ios_base::copyfmt_event] == 1);
    os.setstate(std::ios_base::eofbit);
    CHECK(os.eof() && !os.fail() && (bool)os && !!os && os.rdstate() == std::ios_base::eofbit);
    os.setstate(std::ios_base::failbit);
    CHECK(os.fail() && !(bool)os && !os && !os.bad());
    os.clear(std::ios_base::goodbit);
    CHECK(os.good());
    os.rdbuf(nullptr);                                    /* no buffer: badbit */
    CHECK(os.bad() && os.rdbuf() == nullptr);
    os.rdbuf(&b);
    CHECK(os.good());
    CHECK(std::ios_base::sync_with_stdio(false) == true && std::ios_base::sync_with_stdio(true) == false);
    os.swap(other);
    CHECK(os.precision() == 11 && os.iword(idx) == 5);
    {
        int before = std::ios_base::Init::_Init_cnt;
        std::ios_base::Init init;
        CHECK_B(std::ios_base::Init::_Init_cnt == before + 1);
    }
    /* exceptions(): a state in the mask throws ios_base::failure from the caller's frame */
    int hit = 0;
    try { os.exceptions(std::ios_base::failbit); os.setstate(std::ios_base::failbit); }
    catch (const std::ios_base::failure &e) {
        hit = !strcmp(e.what(), "ios_base::failbit set: iostream stream error") && e.code().value() == 1 && !strcmp(e.code().category().name(), "iostream");
    }
    CHECK(hit && os.fail());
    hit = 0;
    os.clear();
    try { os.exceptions(std::ios_base::badbit); os.clear(std::ios_base::badbit | std::ios_base::eofbit); }
    catch (const std::system_error &e) { hit = !strcmp(e.what(), "ios_base::badbit set: iostream stream error"); }
    CHECK(hit);
    hit = 0;
    os.clear();
    os.exceptions(0);
    os.setstate(std::ios_base::eofbit);
    try { os.exceptions(std::ios_base::eofbit); }         /* setting the mask checks the current state */
    catch (const std::ios_base::failure &e) { hit = strstr(e.what(), "eofbit") != nullptr; }
    CHECK(hit);
    os.clear(); os.exceptions(0);
    hit = 0;                                              /* clear(state, true) rethrows the exception being handled */
    try {
        try { throw 5; }
        catch (int) { os.exceptions(std::ios_base::badbit); os.clear(std::ios_base::badbit, true); }
    } catch (int v) { hit = v == 5; } catch (...) { hit = -1; }
    CHECK(hit == 1);
    os.exceptions(0); os.clear();
}

static void test_ostream()
{
    test_buf b;
    std::ostream os(&b);
#define EXPECT_OUT(text) do { CHECK(!strcmp(OUT(b), text)); if (strcmp(OUT(b), text)) printf("  got '%s'\n", OUT(b)); b.reset(); } while (0)
    os << 42; EXPECT_OUT("42");
    os << -7 << (unsigned)4000000000u << (long)-5 << (unsigned long)6; EXPECT_OUT("-74000000000-56");
    os << (long long)-9223372036854775807ll << (unsigned long long)18446744073709551615ull; EXPECT_OUT("-922337203685477580718446744073709551615");
    os << (short)-1 << (unsigned short)65535; EXPECT_OUT("-165535");
    os << hex_ << 255 << (short)-1; EXPECT_OUT("ffffff");    /* negative short in hex: as unsigned short */
    os.setf(std::ios_base::showbase | std::ios_base::uppercase);
    os << 255 << 0; EXPECT_OUT("0XFF0");
    os.setf(std::ios_base::oct, std::ios_base::basefield);
    os << 8; EXPECT_OUT("010");
    os.flags(std::ios_base::dec | std::ios_base::showpos);
    os << 5 << 0 << (unsigned)5; EXPECT_OUT("+5+05");         /* showpos only for signed */
    os.flags(std::ios_base::dec);
    os.width(6); os << 42 << 1; EXPECT_OUT("    421");          /* width applies once */
    os.width(6); os.fill('*'); os.setf(std::ios_base::left, std::ios_base::adjustfield); os << -42; EXPECT_OUT("-42***");
    os.width(6); os.setf(std::ios_base::internal, std::ios_base::adjustfield); os << -42; EXPECT_OUT("-***42");
    os.width(8); os.setf(std::ios_base::hex | std::ios_base::showbase); os.unsetf(std::ios_base::dec); os << 26; EXPECT_OUT("0x****1a");
    os.flags(std::ios_base::dec); os.fill(' ');
    os << 3.5; EXPECT_OUT("3.5");
    os << 1.0 / 3; EXPECT_OUT("0.333333");
    os << 1e20; EXPECT_OUT("1e+20");
    os.precision(3); os << 3.14159; EXPECT_OUT("3.14");
    os.setf(std::ios_base::fixed, std::ios_base::floatfield); os << 3.14159; EXPECT_OUT("3.142");
    os.setf(std::ios_base::scientific, std::ios_base::floatfield); os << 31415.9; EXPECT_OUT("3.142e+04");
    os.setf(std::ios_base::uppercase); os << 31415.9; EXPECT_OUT("3.142E+04");
    os.flags(std::ios_base::dec | std::ios_base::hexfloat); os << 1.0; EXPECT_OUT("0x1.0000000000000p+0");
    os.flags(std::ios_base::dec | std::ios_base::showpoint); os.precision(4); os << 2.0; EXPECT_OUT("2.000");
    os.flags(std::ios_base::dec); os.precision(6);
    os << 2.5f << (long double)0.25; EXPECT_OUT("2.50.25");
    os << true << false; EXPECT_OUT("10");
    os << boolalpha_ << true << false; EXPECT_OUT("truefalse");
    os.width(7); os << true; EXPECT_OUT("   true");
    os.flags(std::ios_base::dec);
    os << (const void *)0x1234; EXPECT_OUT("0000000000001234");
    os.put('x').put('y'); EXPECT_OUT("xy");
    os.write("hello", 3); EXPECT_OUT("hel");
    int syncs = b.syncs;
    os << endl_; EXPECT_OUT("\n");
    CHECK(b.syncs == syncs + 1);
    os.flush();
    CHECK(b.syncs == syncs + 2 && os.good());
    test_buf src("copied!");
    os << &src; EXPECT_OUT("copied!");
    CHECK(os.good());
    test_buf empty_src("");
    os << &empty_src;                                     /* nothing copied: failbit */
    CHECK(os.fail() && !os.bad());
    os.clear();
    os << (std::streambuf *)nullptr;
    CHECK(os.bad());
    os.clear();
    /* positioning through the buffer's seekoff */
    std::streampos p = os.tellp();
    CHECK((std::streamoff)p == 1000 * 1 + 100 * 2 && b.seeks == 1);
    os.seekp(5, std::ios_base::beg);
    CHECK(b.seeks == 2 && os.good());
    /* a full buffer: badbit */
    b.full_buffer();
    os << 12345;
    CHECK(os.bad() && b.overflows > 0);
    os.clear();
    b.reset();
    os.setstate(std::ios_base::failbit);                  /* a failed stream writes nothing */
    os << 99;
    CHECK(!strcmp(OUT(b), "") && os.fail() && !os.bad());   /* the sentry fails: nothing else changes */
    os.clear();
    /* the tied stream is flushed first */
    test_buf tb;
    std::ostream tied(&tb);
    os.tie(&tied);
    int ts = tb.syncs;
    os << 1;
    CHECK(tb.syncs == ts + 1);
    os.tie(nullptr);
    b.reset();
    /* unitbuf syncs after each output */
    os.setf(std::ios_base::unitbuf);
    syncs = b.syncs;
    os << 1 << 2;
    CHECK(b.syncs == syncs + 2);
    os.unsetf(std::ios_base::unitbuf);
    b.reset();
    /* exceptions while writing: a full buffer with badbit in the mask */
    int hit = 0;
    b.full_buffer();
    os.exceptions(std::ios_base::badbit);
    try { os << 1234; } catch (const std::ios_base::failure &) { hit = 1; }
    CHECK(hit && os.bad());
    os.exceptions(0); os.clear(); b.reset();
    /* a derived stream (the program constructs the virtual base) */
    {
        my_ostream m;
        m << 77;
        CHECK(!strcmp(m.buf.out, "77") && m.rdbuf() == &m.buf && m.good());
        CHECK((char *)static_cast<std::ios_base *>(&m) - (char *)&m > 16);   /* the virtual base sits after the members */
    }
    /* wide streams */
    wtest_buf wb;
    std::wostream wos(&wb);
    wos << 12 << 3.5 << true;
    CHECK(!memcmp(wb.out, L"123.51", 7 * sizeof(wchar_t)));
    wos.fill(L'·'); wos.width(4); wos << 7;
    CHECK(wb.out[6] == L'·' && wb.out[9] == L'7');
}

static void test_istream()
{
    test_buf b("  42 -17 3.25 1 0x1A 9999999999 abc");
    std::istream is(&b);
    int i = 0; double d = 0; bool bl = false; long l = 0;
    is >> i;
    CHECK(i == 42 && is.good());
    is >> l >> d >> bl;
    CHECK(l == -17 && d == 3.25 && bl && is.good());
    is.setf(0, std::ios_base::basefield);                 /* base from the prefix */
    is >> i;
    CHECK(i == 26 && is.good());
    is.setf(std::ios_base::dec, std::ios_base::basefield);
    is >> i;                                              /* out of range for int: failbit, the limit */
    CHECK(is.fail() && i == 2147483647);
    is.clear();
    is >> i;                                              /* not a number: failbit, 0 */
    CHECK(is.fail() && i == 0);
    is.clear();
    char word[8];
    is.getline(word, 8);
    CHECK(!strcmp(word, "abc") && is.eof() && is.gcount() == 3);   /* the failed >> skipped the blank */
    is.clear();
    is >> i;                                              /* at the end */
    CHECK(is.fail() && is.eof());

    test_buf b2("x,yz\nnext line\nabcdefghij");
    std::istream s2(&b2);
    CHECK(s2.peek() == 'x' && s2.gcount() == 0);
    CHECK(s2.get() == 'x' && s2.gcount() == 1);
    char ch = 0;
    s2.get(ch);
    CHECK(ch == ',');
    char buf[16];
    s2.get(buf, 16, '\n');                                /* stops before the delimiter */
    CHECK(!strcmp(buf, "yz") && s2.peek() == '\n');
    s2.ignore();
    s2.getline(buf, 16);
    CHECK(!strcmp(buf, "next line") && s2.gcount() == 10);
    s2.getline(buf, 4);                                   /* too long: failbit, what fits */
    CHECK(s2.fail() && !strcmp(buf, "abc"));
    s2.clear();
    CHECK(s2.get() == 'd');
    s2.unget();
    CHECK(s2.get() == 'd');
    s2.putback('d');
    CHECK(s2.get() == 'd' && s2.good());
    s2.putback('q');                                      /* not the previous character: badbit */
    CHECK(s2.bad());
    s2.clear();
    s2.read(buf, 3);
    CHECK(!memcmp(buf, "efg", 3) && s2.gcount() == 3);
    CHECK(s2.readsome(buf, 2) == 2 && !memcmp(buf, "hi", 2));
    s2.read(buf, 5);                                      /* short read: eof and fail */
    CHECK(s2.gcount() == 1 && s2.eof() && s2.fail());
    s2.clear();
    CHECK(s2.get() == -1 && s2.eof() && s2.fail());
    s2.clear();
    CHECK(s2.peek() == -1 && s2.eof());
    s2.clear();
    CHECK((std::streamoff)s2.tellg() == 1000 + 100 && s2.sync() == 0);
    s2.seekg(3, std::ios_base::cur);
    CHECK(s2.good());

    test_buf b3("true false 12 0xFF 1e400 7");
    std::istream s3(&b3);
    s3 >> boolalpha_;
    bool t = false, f = true;
    s3 >> t >> f;
    CHECK(t && !f && s3.good());
    s3.unsetf(std::ios_base::boolalpha);
    unsigned long long ull = 0;
    s3 >> ull;
    CHECK(ull == 12);
    void *ptr = nullptr;
    s3 >> ptr;
    CHECK(ptr == (void *)0xFF);
    s3 >> d;                                              /* overflow: failbit */
    CHECK(s3.fail());
    s3.clear();
    short sh = 0;
    s3 >> sh;
    CHECK(sh == 7);
    test_buf b4("70000 -40000");
    std::istream s4(&b4);
    s4 >> sh;                                             /* short range */
    CHECK(s4.fail() && sh == 32767);
    s4.clear();
    s4 >> sh;
    CHECK(s4.fail() && sh == -32768);
    test_buf b5("2");
    std::istream s5(&b5);
    s5 >> bl;                                             /* 2 is not a bool */
    CHECK(s5.fail());
    /* skipws off: leading space fails */
    test_buf b6(" 5");
    std::istream s6(&b6);
    s6.unsetf(std::ios_base::skipws);
    s6 >> i;
    CHECK(s6.fail());
    /* exceptions: failbit in the mask */
    test_buf b7("x");
    std::istream s7(&b7);
    s7.exceptions(std::ios_base::failbit);
    int hit = 0;
    try { s7 >> i; } catch (const std::ios_base::failure &e) { hit = strstr(e.what(), "failbit") != nullptr; }
    CHECK(hit);
    /* iostream: both directions on one buffer */
    test_buf b8("123");
    std::iostream io(&b8);
    io >> i;
    io.clear();                                           /* reading to the end set eofbit, which stops output */
    io << i + 1;
    CHECK(i == 123 && !strcmp(b8.out, "124") && io.rdbuf() == &b8);
}

static void test_std_streams()
{
    CHECK(std::cout.rdbuf() != nullptr && std::cout.good() && std::cin.tie() == &std::cout && std::cerr.tie() == &std::cout);
    CHECK((std::cerr.flags() & std::ios_base::unitbuf) && !(std::cout.flags() & std::ios_base::unitbuf) && std::clog.tie() == nullptr);
    CHECK(std::wcout.rdbuf() != nullptr && std::cout.getloc() == std::locale::classic());
    /* redirected into a program buffer */
    test_buf b;
    std::streambuf *old = std::cout.rdbuf(&b);
    std::cout << 5 << 6;
    CHECK(!strcmp(b.out, "56"));
    std::cout.rdbuf(old);
    /* the real one writes to the C runtime's stdout, in order with printf */
    int saved = _dup(1);
    void *f = freopen("msvcp_cout.txt", "w", crt_stdout());
    CHECK(f != nullptr);
    printf("A");
    std::cout << 1;
    printf("B");
    std::cout.write("cd", 2);
    std::cout.flush();
    fflush(crt_stdout());
    _dup2(saved, 1);
    void *in = fopen("msvcp_cout.txt", "r");
    char text[16] = { 0 };
    if (in) { fread(text, 1, sizeof text - 1, in); fclose(in); }
    CHECK(!strcmp(text, "A1Bcd"));
    if (strcmp(text, "A1Bcd")) printf("  cout wrote '%s'\n", text);
    remove("msvcp_cout.txt");
    /* _Fiopen: the headers' basic_filebuf::open */
    _iobuf *fp = std::_Fiopen("msvcp_fiopen.txt", std::ios_base::out | std::ios_base::trunc, 0x40);
    CHECK(fp != nullptr);
    if (fp) fclose(fp);
    CHECK(std::_Fiopen("msvcp_fiopen.txt", std::ios_base::in | std::ios_base::trunc, 0x40) == nullptr);   /* invalid combination */
    fp = std::_Fiopen("msvcp_fiopen.txt", std::ios_base::in | std::ios_base::binary, 0x40);
    CHECK(fp != nullptr);
    if (fp) fclose(fp);
    CHECK(std::_Fiopen("msvcp_missing.txt", std::ios_base::in, 0x40) == nullptr);
    CHECK(std::_Fiopen("msvcp_fiopen.txt", std::ios_base::out | 0x80 /* _Noreplace */, 0x40) == nullptr);
    remove("msvcp_fiopen.txt");
}

/* basic_streambuf's public interface over a program's buffer (the default virtual functions of msvcp140) */
struct plain_buf : std::streambuf {
    char data[16];
    plain_buf(const char *s) { size_t n = strlen(s); memcpy(data, s, n); setg(data, data, data + n); setp(data, data + sizeof data); }
    char *g() const { return gptr(); }
    char *p() const { return pptr(); }
    long long gn() const { return _Gnavail(); }
    long long pn() const { return _Pnavail(); }
    void bump() { gbump(1); pbump(2); }
    void put_area(char *f, char *n, char *l) { setp(f, n, l); }
    int under() { return underflow(); }
    int over() { return overflow('x'); }
    int back() { return pbackfail('x'); }
    long long many() { return showmanyc(); }
};
static void test_streambuf()
{
    plain_buf b("abc");
    CHECK(b.sgetc() == 'a' && b.sbumpc() == 'a' && b.snextc() == 'c' && b.gn() == 1);
    CHECK(b.sungetc() == 'b' && b.sputbackc('a') == 'a' && b.sputbackc('z') == -1);   /* at the start: pbackfail (eof) */
    b.stossc();
    CHECK(b.sgetc() == 'b' && b.in_avail() == 2);
    char t[8];
    CHECK(b.sgetn(t, 8) == 2 && !memcmp(t, "bc", 2) && b.sgetc() == -1 && b.sbumpc() == -1 && b.in_avail() == 0);
    CHECK(b.snextc() == -1);
    CHECK(b.sputc('X') == 'X' && b.sputn("YZ", 2) == 2 && b.p() == b.data + 3 && !memcmp(b.data, "XYZ", 3));
    CHECK(b.pn() == 13);
    b.bump();
    CHECK(b.p() == b.data + 5);
    b.put_area(b.data, b.data + 15, b.data + 16);
    CHECK(b.sputn("12345", 5) == 1 && b.data[15] == '1');   /* one slot left, then overflow fails */
    CHECK(b.under() == -1 && b.over() == -1 && b.back() == -1 && b.many() == 0);
    CHECK(b.pubsetbuf(nullptr, 0) == &b && b.pubsync() == 0);
    std::streampos p = b.pubseekoff(3, std::ios_base::beg);
    CHECK((std::streamoff)p == -1);                        /* the default seekoff cannot seek */
    CHECK((std::streamoff)b.pubseekpos(std::streampos(4)) == -1);
    std::locale l = b.getloc();
    CHECK(l == std::locale::classic());
    std::locale old = b.pubimbue(std::locale::classic());
    CHECK(old == l && b.getloc() == l);
    b._Lock(); b._Unlock();
}

/* ================================================================== <iomanip>, new_handler, <random> helpers, legacy locks */
namespace std {
template <class T> struct _Smanip { void (__cdecl *_Pfun)(ios_base &, T); T _Manarg; };
__declspec(dllimport) _Smanip<streamsize> __cdecl setw(streamsize);
__declspec(dllimport) _Smanip<streamsize> __cdecl setprecision(streamsize);
__declspec(dllimport) _Smanip<int> __cdecl setbase(int);
__declspec(dllimport) _Smanip<int> __cdecl setiosflags(int);
__declspec(dllimport) _Smanip<int> __cdecl resetiosflags(int);
typedef void (__cdecl *new_handler)();
__declspec(dllimport) new_handler __cdecl set_new_handler(new_handler) noexcept;
__declspec(dllimport) new_handler __cdecl get_new_handler() noexcept;
__declspec(dllimport) void __cdecl _MP_Mul(unsigned long long *const, unsigned long long, unsigned long long);
__declspec(dllimport) void __cdecl _MP_Add(unsigned long long *const, unsigned long long);
__declspec(dllimport) void __cdecl _MP_Rem(unsigned long long *const, unsigned long long);
__declspec(dllimport) unsigned long long __cdecl _MP_Get(unsigned long long *const);
[[noreturn]] __declspec(dllimport) void __cdecl _XGetLastError();
struct _Crt_new_delete_ { int x; };
template <class C> class _Yarn;
} // namespace std
namespace stdext { namespace threads {
__declspec(dllimport) void __cdecl _Mtx_new(void *&);
__declspec(dllimport) void __cdecl _Mtx_delete(void *);
__declspec(dllimport) void __cdecl _Mtx_lock(void *);
__declspec(dllimport) void __cdecl _Mtx_unlock(void *);
} }
extern "C" {
__declspec(dllimport) void __cdecl _Lock_shared_ptr_spin_lock();
__declspec(dllimport) void __cdecl _Unlock_shared_ptr_spin_lock();
__declspec(dllimport) void __cdecl _Mtxinit(void *);
__declspec(dllimport) void __cdecl _Mtxdst(void *);
__declspec(dllimport) void __cdecl _Mtxlock(void *);
__declspec(dllimport) void __cdecl _Mtxunlock(void *);
__declspec(dllimport) double __cdecl _WStod(const wchar_t *, wchar_t **, long);
__declspec(dllimport) double __cdecl _WStodx(const wchar_t *, wchar_t **, long, int *);
__declspec(dllimport) float __cdecl _WStofx(const wchar_t *, wchar_t **, long, int *);
__declspec(dllimport) int __cdecl _To_byte(const wchar_t *, char *);
__declspec(dllimport) int __cdecl _To_wide(const char *, wchar_t *);
__declspec(dllimport) void __stdcall SetLastError(unsigned long);
__declspec(dllimport) int __stdcall TryEnterCriticalSection(void *);
__declspec(dllimport) void __stdcall LeaveCriticalSection(void *);
}
static void __cdecl my_new_handler() {}
static void test_misc()
{
    test_buf b;
    std::ostream os(&b);
    std::_Smanip<std::streamsize> w = std::setw(5), p = std::setprecision(2);
    w._Pfun(os, w._Manarg); p._Pfun(os, p._Manarg);
    CHECK(os.width() == 5 && os.precision() == 2 && w._Manarg == 5);
    os << 3.14159;
    CHECK(!strcmp(b.out, "  3.1") && os.width() == 0);
    b.reset();
    std::_Smanip<int> base = std::setbase(16);
    base._Pfun(os, base._Manarg);
    CHECK((os.flags() & std::ios_base::basefield) == std::ios_base::hex);
    base = std::setbase(7);                               /* not 8/10/16: no base flag */
    base._Pfun(os, base._Manarg);
    CHECK((os.flags() & std::ios_base::basefield) == 0);
    std::_Smanip<int> set = std::setiosflags(std::ios_base::showpos | std::ios_base::uppercase), reset = std::resetiosflags(std::ios_base::uppercase);
    set._Pfun(os, set._Manarg);
    CHECK((os.flags() & (std::ios_base::showpos | std::ios_base::uppercase)) == (std::ios_base::showpos | std::ios_base::uppercase));
    reset._Pfun(os, reset._Manarg);
    CHECK((os.flags() & std::ios_base::showpos) && !(os.flags() & std::ios_base::uppercase));

    CHECK(std::get_new_handler() == nullptr);
    CHECK(std::set_new_handler(my_new_handler) == nullptr && std::get_new_handler() == my_new_handler);
    CHECK(std::set_new_handler(nullptr) == my_new_handler && std::get_new_handler() == nullptr);

    unsigned long long mp[5];
    std::_MP_Mul(mp, 0xFFFFFFFFFFFFFFFFull, 0xFFFFFFFFFFFFFFFFull);   /* (2^64-1)^2 */
    std::_MP_Add(mp, 0xFFFFFFFFFFFFFFFFull);
    std::_MP_Add(mp, 0xFFFFFFFFFFFFFFFFull);             /* = 2^128 - 1 + 2^64 - 1: carries out of 128 bits */
    std::_MP_Rem(mp, 1000000007ull);
    unsigned __int128 big = (unsigned __int128)0xFFFFFFFFFFFFFFFFull * 0xFFFFFFFFFFFFFFFFull;
    unsigned long long expect = (unsigned long long)(((big % 1000000007ull) + 2 * (0xFFFFFFFFFFFFFFFFull % 1000000007ull)) % 1000000007ull);
    CHECK_B(std::_MP_Get(mp) == expect);
    std::_MP_Mul(mp, 48271, 12345);                       /* minstd_rand's step */
    std::_MP_Rem(mp, 2147483647);
    CHECK(std::_MP_Get(mp) == 48271ull * 12345 % 2147483647);
    if (!native) {                                        /* Microsoft's divides by zero */
        std::_MP_Rem(mp, 0);                              /* a zero modulus leaves the value */
        CHECK(std::_MP_Get(mp) == 48271ull * 12345 % 2147483647);
    }

    _Lock_shared_ptr_spin_lock(); _Unlock_shared_ptr_spin_lock();
    _Lock_shared_ptr_spin_lock(); _Unlock_shared_ptr_spin_lock();
    alignas(8) char cs[40];
    _Mtxinit(cs);
    _Mtxlock(cs);
    CHECK(TryEnterCriticalSection(cs));                  /* recursive: the owner enters again */
    LeaveCriticalSection(cs);
    _Mtxunlock(cs);
    _Mtxdst(cs);
    void *m = nullptr;
    stdext::threads::_Mtx_new(m);
    CHECK(m != nullptr);
    stdext::threads::_Mtx_lock(m); stdext::threads::_Mtx_unlock(m);
    stdext::threads::_Mtx_delete(m);
    stdext::threads::_Mtx_delete(nullptr);

    wchar_t *end;
    CHECK(_WStod(L"2.5e1x", &end, 1) == 250.0 && *end == L'x');
    int err = -1;
    CHECK_B(_WStodx(L"1e999", &end, 0, &err) > 1e308 && err == 34);
    CHECK(_WStofx(L"é", &end, 0, &err) == 0 && *end == L'é');   /* no number: nothing consumed */
    char bytes[260]; wchar_t wide[260];
    /* the length with the terminator (bug: the builtin returned the buffer; Microsoft's returns this) */
    CHECK(_To_byte(L"path\\file.txt", bytes) == 14 && !strcmp(bytes, "path\\file.txt"));
    CHECK(_To_wide("abc", wide) == 4 && !memcmp(wide, L"abc", 4 * sizeof(wchar_t)));

    SetLastError(2);
    int hit = 0;
    try { std::_XGetLastError(); }
    catch (const std::system_error &e) { hit = e.code().value() == 2 && !strcmp(e.code().category().name(), "system") && e.what()[0]; }
    CHECK(hit);
}

/* time_put and codecvt<char16_t/char32_t, char> */
struct tm_ { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };
namespace std {
template <class E> struct ostreambuf_iterator_ { bool _Failed; basic_streambuf<E, char_traits<E>> *_Strbuf; };
}
extern "C" {
/* time_put<char> and the UTF codecvts through their decorated exports (the iterator template needs
 * std::ostreambuf_iterator's exact name, so these are declared by symbol) */
__declspec(dllimport) size_t __cdecl time_put_Getcat(const std::locale::facet **, const std::locale *) __asm__("?_Getcat@?$time_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z");
__declspec(dllimport) size_t __cdecl cvt16_Getcat(const std::locale::facet **, const std::locale *) __asm__("?_Getcat@?$codecvt@_SDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z");
__declspec(dllimport) size_t __cdecl cvt32_Getcat(const std::locale::facet **, const std::locale *) __asm__("?_Getcat@?$codecvt@_UDU_Mbstatet@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z");
}
static void test_time_put_codecvt()
{
    const std::locale &c = std::locale::classic();
    const std::locale::facet *tp = nullptr;
    CHECK(time_put_Getcat(&tp, &c) == 5 && tp != nullptr);
    test_buf b;
    std::ostream os(&b);
    tm_ t = { 5, 4, 3, 2, 0, 124, 2, 1, 0 };              /* 2024-01-02 03:04:05, a Tuesday */
    typedef std::ostreambuf_iterator_<char> it_t;
    typedef it_t *(__stdcall *do_put_t)(const void *, it_t *, it_t *, std::ios_base *, char, const tm_ *, char, char);
    do_put_t do_put = (do_put_t)(*(void ***)tp)[3];
    it_t it = { false, &b }, ret;
    do_put(tp, &ret, &it, &os, ' ', &t, 'Y', 0);
    do_put(tp, &ret, &ret, &os, ' ', &t, 'm', 0);
    do_put(tp, &ret, &ret, &os, ' ', &t, 'a', 0);
    CHECK(!strcmp(b.out, "202401Tue") && !ret._Failed);

    const std::locale::facet *f16 = nullptr, *f32 = nullptr;
    CHECK(cvt16_Getcat(&f16, &c) == 2 && cvt32_Getcat(&f32, &c) == 2 && f16 && f32);
    typedef int (__stdcall *in16_t)(const void *, std::_Mbstatet *, const char *, const char *, const char **, char16_t *, char16_t *, char16_t **);
    typedef int (__stdcall *out16_t)(const void *, std::_Mbstatet *, const char16_t *, const char16_t *, const char16_t **, char *, char *, char **);
    typedef int (__stdcall *in32_t)(const void *, std::_Mbstatet *, const char *, const char *, const char **, char32_t *, char32_t *, char32_t **);
    in16_t in16 = (in16_t)(*(void ***)f16)[6]; out16_t out16 = (out16_t)(*(void ***)f16)[7];
    in32_t in32 = (in32_t)(*(void ***)f32)[6];
    std::_Mbstatet st = {};
    const char utf8[] = "a\xC3\xA9\xF0\x9F\x98\x80";       /* a, U+00E9, U+1F600 */
    const char *m1; char16_t u16[8]; char16_t *m2;
    CHECK(in16(f16, &st, utf8, utf8 + 7, &m1, u16, u16 + 8, &m2) == std::codecvt_base::ok && m2 == u16 + 4);
    CHECK(u16[0] == u'a' && u16[1] == 0xE9 && u16[2] == 0xD83D && u16[3] == 0xDE00);
    CHECK_B(in16(f16, &st, utf8, utf8 + 7, &m1, u16, u16 + 3, &m2) == std::codecvt_base::partial && m1 == utf8 + 3);   /* no room for the pair */
    CHECK_B(in16(f16, &st, utf8, utf8 + 6, &m1, u16, u16 + 8, &m2) == std::codecvt_base::partial && m1 == utf8 + 3);   /* incomplete sequence */
    CHECK_B(in16(f16, &st, "\xC0\x80", "\xC0\x80" + 2, &m1, u16, u16 + 8, &m2) == std::codecvt_base::error);         /* overlong */
    const char16_t back[] = { u'a', 0xE9, 0xD83D, 0xDE00 }; const char16_t *bm; char out[16]; char *om;
    CHECK_B(out16(f16, &st, back, back + 4, &bm, out, out + 16, &om) == std::codecvt_base::ok && om - out == 7 && !memcmp(out, utf8, 7));
    const char16_t lone[] = { 0xDE00 };
    CHECK_B(out16(f16, &st, lone, lone + 1, &bm, out, out + 16, &om) == std::codecvt_base::error);
    char32_t u32[4]; char32_t *m3;
    CHECK(in32(f32, &st, utf8, utf8 + 7, &m1, u32, u32 + 4, &m3) == std::codecvt_base::ok && m3 == u32 + 3 && u32[2] == 0x1F600);
}

/* num_put/num_get private helpers (exported for binary compatibility), and the classic stream locale
 * with a named C runtime locale */
namespace std { template <class E> struct istreambuf_iterator_ { basic_streambuf<E, char_traits<E>> *_Strbuf; bool _Got; E _Val; }; }
typedef std::ostreambuf_iterator_<char> out_it;
typedef std::istreambuf_iterator_<char> in_it0;
extern "C" {
__declspec(dllimport) size_t __cdecl num_put_Getcat(const std::locale::facet **, const std::locale *) __asm__("?_Getcat@?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z");
__declspec(dllimport) size_t __cdecl num_get_Getcat(const std::locale::facet **, const std::locale *) __asm__("?_Getcat@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z");
__declspec(dllimport) char *__cdecl np_Ffmt(const void *, char *, char, int) __asm__("?_Ffmt@?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBAPEADPEADDH@Z");
__declspec(dllimport) char *__cdecl np_Ifmt(const void *, char *, const char *, int) __asm__("?_Ifmt@?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBAPEADPEADPEBDH@Z");
__declspec(dllimport) out_it *__cdecl np_Fput(const void *, out_it *, out_it *, std::ios_base *, char, const char *, size_t) __asm__("?_Fput@?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBA?AV?$ostreambuf_iterator@DU?$char_traits@D@std@@@2@V32@AEAVios_base@2@DPEBD_K@Z");
__declspec(dllimport) out_it *__cdecl np_Iput(const void *, out_it *, out_it *, std::ios_base *, char, char *, size_t) __asm__("?_Iput@?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBA?AV?$ostreambuf_iterator@DU?$char_traits@D@std@@@2@V32@AEAVios_base@2@DPEAD_K@Z");
__declspec(dllimport) out_it *__cdecl np_Put(const void *, out_it *, out_it *, const char *, size_t) __asm__("?_Put@?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBA?AV?$ostreambuf_iterator@DU?$char_traits@D@std@@@2@V32@PEBD_K@Z");
__declspec(dllimport) out_it *__cdecl np_Rep(const void *, out_it *, out_it *, char, size_t) __asm__("?_Rep@?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBA?AV?$ostreambuf_iterator@DU?$char_traits@D@std@@@2@V32@D_K@Z");
__declspec(dllimport) int __cdecl ng_Getifld(const void *, char *, in_it0 *, in_it0 *, int, const std::locale *) __asm__("?_Getifld@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBAHPEADAEAV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@1HAEBVlocale@2@@Z");
__declspec(dllimport) int __cdecl ng_Getffld(const void *, char *, in_it0 *, in_it0 *, std::ios_base *, int *) __asm__("?_Getffld@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBAHPEADAEAV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@1AEAVios_base@2@PEAH@Z");
__declspec(dllimport) int __cdecl ng_Getffldx(const void *, char *, in_it0 *, in_it0 *, std::ios_base *, int *) __asm__("?_Getffldx@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBAHPEADAEAV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@1AEAVios_base@2@PEAH@Z");
__declspec(dllimport) extern const char ng_Src_ifld[] __asm__("?_Src@?1??_Getifld@?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@AEBAHPEADAEAV?$istreambuf_iterator@DU?$char_traits@D@std@@@3@1HAEBVlocale@3@@Z@4QBDB");
}
static void test_num_helpers()
{
    const std::locale &c = std::locale::classic();
    const std::locale::facet *np = nullptr, *ng = nullptr;
    CHECK(num_put_Getcat(&np, &c) == 4 && num_get_Getcat(&ng, &c) == 4 && np && ng);
    char fmt[32];
    CHECK(!strcmp(np_Ffmt(np, fmt, 0, std::ios_base::fixed | std::ios_base::showpos), "%+.*f"));
    CHECK(!strcmp(np_Ffmt(np, fmt, 'L', std::ios_base::scientific | std::ios_base::uppercase | std::ios_base::showpoint), "%#.*LE"));
    CHECK(!strcmp(np_Ffmt(np, fmt, 0, 0), "%.*g") && !strcmp(np_Ffmt(np, fmt, 0, std::ios_base::hexfloat), "%.*a"));
    CHECK(!strcmp(np_Ifmt(np, fmt, "ld", std::ios_base::dec), "%ld") && !strcmp(np_Ifmt(np, fmt, "Lu", std::ios_base::hex | std::ios_base::showbase | std::ios_base::uppercase), "%#I64X"));
    CHECK(!strcmp(np_Ifmt(np, fmt, "ld", std::ios_base::oct), "%lo"));
    test_buf b;
    std::ostream os(&b);
    out_it it = { false, &b }, ret;
    char digits[] = "1234567";
    np_Iput(np, &ret, &it, &os, ' ', digits, 7);
    np_Put(np, &ret, &ret, "|", 1);
    np_Rep(np, &ret, &ret, '*', 3);
    np_Fput(np, &ret, &ret, &os, ' ', "2.5", 3);
    CHECK(!strcmp(b.out, "1234567|***2.5") && !ret._Failed);
    os.width(6); b.reset(); it = { false, &b };
    np_Iput(np, &ret, &it, &os, '_', digits, 2);
    CHECK(!strcmp(b.out, "____12"));                                     /* padded to the width */
    {
        test_buf in("0x1fz");
        std::istream is(&in);
        in_it0 first = { &in, false, 0 }, last = { nullptr, false, 0 };
        char ac[64];
        CHECK_B(ng_Getifld(ng, ac, &first, &last, 0, &c) == 16 && !strcmp(ac, "0x1f"));
        test_buf in2("-12.5e3x"), in3("abc");
        in_it0 f2 = { &in2, false, 0 }, f3 = { &in3, false, 0 };
        int hexexp = 0;
        CHECK_B(ng_Getffld(ng, ac, &f2, &last, &is, &hexexp) == 0 && !strcmp(ac, "-12.5e3"));
        CHECK(ng_Getffldx(ng, ac, &f3, &last, &is, &hexexp) == 0 && ac[0] == 0);   /* no number: empty field */
        CHECK(!strcmp(ng_Src_ifld, "0123456789ABCDEFabcdef-+Xx"));
    }
    /* regression: with a named C runtime LC_NUMERIC, num_put printed the CRT's ',' through the classic
     * stream locale (the CRT's printf now follows LC_NUMERIC) */
    CHECK(setlocale(0, "German_Germany.1252") != nullptr);
    b.reset();
    os.width(0);
    os << 1.5;
    CHECK(!strcmp(b.out, "1.5"));
    b.reset(); it = { false, &b };
    np_Fput(np, &ret, &it, &os, ' ', "3,25", 4);                         /* _Fput gets the CRT's point too */
    CHECK(!strcmp(b.out, "3.25"));
    setlocale(0, "C");
}

/* time_get<char>: the classic locale's names and a named locale's (through the decorated exports) */
typedef std::istreambuf_iterator_<char> in_it;
extern "C" {
__declspec(dllimport) size_t __cdecl time_get_Getcat(const std::locale::facet **, const std::locale *) __asm__("?_Getcat@?$time_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@SA_KPEAPEBVfacet@locale@2@PEBV42@@Z");
__declspec(dllimport) in_it *__cdecl time_get_fmt(const void *, in_it *, in_it *, in_it *, std::ios_base *, int *, tm_ *, const char *, const char *) __asm__("?get@?$time_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@QEBA?AV?$istreambuf_iterator@DU?$char_traits@D@std@@@2@V32@0AEAVios_base@2@AEAHPEAUtm@@PEBD4@Z");
}
typedef in_it *(__stdcall *tg_fn)(const void *, in_it *, in_it *, in_it *, std::ios_base *, int *, tm_ *);
typedef in_it *(__stdcall *tg_get_fn)(const void *, in_it *, in_it *, in_it *, std::ios_base *, int *, tm_ *, char, char);
static int tg_run(const std::locale::facet *f, int slot, const char *text, tm_ *t, std::istream &, test_buf &)
{
    test_buf b(text);
    std::istream is(&b);
    in_it first = { &b, false, 0 }, last = { nullptr, false, 0 }, ret;
    int st = 0;
    ((tg_fn)(*(void ***)f)[slot])(f, &ret, &first, &last, &is, &st, t);
    return st;
}
static void test_time_get()
{
    const std::locale &c = std::locale::classic();
    const std::locale::facet *tg = nullptr;
    CHECK(time_get_Getcat(&tg, &c) == 5 && tg != nullptr);
    test_buf b("");
    std::istream is(&b);
    typedef int (__stdcall *order_fn)(const void *);
    CHECK(((order_fn)(*(void ***)tg)[3])(tg) == 2);                         /* mdy */
    tm_ t = {};
    int st = tg_run(tg, 5, "01/02/2024", &t, is, b);
    CHECK(!(st & 2) && t.tm_mon == 0 && t.tm_mday == 2 && t.tm_year == 124);
    st = tg_run(tg, 5, "13/40/2024", &t, is, b);
    CHECK(st & 2);                                                          /* no 13th month */
    st = tg_run(tg, 6, "Tuesday!", &t, is, b); CHECK(!(st & 2) && t.tm_wday == 2);
    st = tg_run(tg, 6, "fri", &t, is, b); CHECK(!(st & 2) && t.tm_wday == 5);      /* case-blind, abbreviated */
    st = tg_run(tg, 6, "Fry", &t, is, b); CHECK(st & 2);
    st = tg_run(tg, 7, "Feb", &t, is, b); CHECK(!(st & 2) && t.tm_mon == 1);
    st = tg_run(tg, 4, "03:04:05", &t, is, b); CHECK(!(st & 2) && t.tm_hour == 3 && t.tm_min == 4 && t.tm_sec == 5);
    st = tg_run(tg, 4, "03-04", &t, is, b); CHECK(st & 2);
    st = tg_run(tg, 8, "99", &t, is, b); CHECK(!(st & 2) && t.tm_year == 99);
    st = tg_run(tg, 8, "05", &t, is, b); CHECK(!(st & 2) && t.tm_year == 105);
    {
        test_buf b1("2024-03-15 1:45 PM"), b2("12:30"), b3("x");
        in_it first = { &b1, false, 0 }, last = { nullptr, false, 0 }, ret;
        const char fmt[] = "%Y-%m-%d %I:%M %p";
        st = 0; tm_ u = {};
        time_get_fmt(tg, &ret, &first, &last, &is, &st, &u, fmt, fmt + sizeof fmt - 1);
        CHECK(!(st & 2) && u.tm_year == 124 && u.tm_mon == 2 && u.tm_mday == 15 && u.tm_hour == 13 && u.tm_min == 45);
        first = { &b2, false, 0 }; st = 0;
        typedef in_it *(__stdcall *get_fn)(const void *, in_it *, in_it *, in_it *, std::ios_base *, int *, tm_ *, char, char);
        ((get_fn)(*(void ***)tg)[9])(tg, &ret, &first, &last, &is, &st, &u, 'R', 0);
        CHECK(!(st & 2) && u.tm_hour == 12 && u.tm_min == 30);
        first = { &b3, false, 0 }; st = 0;
        ((get_fn)(*(void ***)tg)[9])(tg, &ret, &first, &last, &is, &st, &u, 'Q', 0);
        CHECK(st & 2);                                                      /* unknown specifier */
    }
    /* a named locale: its month names and date order */
    std::locale::_Locimp *imp = std::locale::_Locimp::_New_Locimp(false);
    { std::_Locinfo li("de-DE"); std::locale::_Locimp::_Makeloc(li, 0x3f, imp, nullptr); }
    std::locale de(imp);
    const std::locale::facet *dg = nullptr;
    CHECK(time_get_Getcat(&dg, &de) == 5 && dg != nullptr && ((order_fn)(*(void ***)dg)[3])(dg) == 1);   /* dmy */
    st = tg_run(dg, 7, "M\xe4rz", &t, is, b);   /* 1252 (the locale's ANSI code page) */ CHECK(!(st & 2) && t.tm_mon == 2);
    st = tg_run(dg, 6, "Mittwoch", &t, is, b); CHECK(!(st & 2) && t.tm_wday == 3);
    st = tg_run(dg, 5, "15/03/2024", &t, is, b); CHECK(!(st & 2) && t.tm_mday == 15 && t.tm_mon == 2 && t.tm_year == 124);
    CHECK(!strcmp(setlocale(0, nullptr), "C"));                             /* making the facet left the CRT alone */
}

/* ================================================================== experimental filesystem, __crt*, time_base, special math, tzdb */
extern "C" {
__declspec(dllimport) void *__stdcall LoadLibraryA(const char *);
__declspec(dllimport) void *__stdcall GetProcAddress(void *, const char *);
__declspec(dllimport) unsigned long __stdcall GetTempPathW(unsigned long, wchar_t *);
__declspec(dllimport) int __stdcall SetCurrentDirectoryW(const wchar_t *);
__declspec(dllimport) unsigned long __stdcall GetCurrentDirectoryW(unsigned long, wchar_t *);
__declspec(dllimport) void *__stdcall CreateFileW(const wchar_t *, unsigned long, unsigned long, void *, unsigned long, unsigned long, void *);
__declspec(dllimport) int __stdcall WriteFile(void *, const void *, unsigned long, unsigned long *, void *);
__declspec(dllimport) int __stdcall SetFileAttributesW(const wchar_t *, unsigned long);
__declspec(dllimport) unsigned long __stdcall GetLastError(void);
__declspec(dllimport) void __stdcall SetLastError(unsigned long);
int __cdecl wcscmp(const wchar_t *, const wchar_t *);
/* <experimental/filesystem> */
__declspec(dllimport) int __cdecl _Stat(const wchar_t *, int *);
__declspec(dllimport) int __cdecl _Lstat(const wchar_t *, int *);
__declspec(dllimport) unsigned long long __cdecl _File_size(const wchar_t *);
__declspec(dllimport) long long __cdecl _Last_write_time(const wchar_t *);
__declspec(dllimport) int __cdecl _Set_last_write_time(const wchar_t *, long long);
__declspec(dllimport) int __cdecl _Chmod(const wchar_t *, int);
__declspec(dllimport) void *__cdecl _Open_dir(wchar_t *, const wchar_t *, int &, int &);
__declspec(dllimport) wchar_t *__cdecl _Read_dir(wchar_t *, void *, int &);
__declspec(dllimport) void __cdecl _Close_dir(void *);
__declspec(dllimport) bool __cdecl _Current_get(wchar_t *);
__declspec(dllimport) bool __cdecl _Current_set(const wchar_t *);
__declspec(dllimport) wchar_t *__cdecl _Temp_get(wchar_t *);
__declspec(dllimport) wchar_t *__cdecl _Symlink_get(wchar_t *, const wchar_t *);
__declspec(dllimport) int __cdecl _Make_dir(const wchar_t *, const wchar_t *);
__declspec(dllimport) bool __cdecl _Remove_dir(const wchar_t *);
__declspec(dllimport) int __cdecl _Copy_file(const wchar_t *, const wchar_t *);
__declspec(dllimport) int __cdecl _Rename(const wchar_t *, const wchar_t *);
__declspec(dllimport) int __cdecl _Unlink(const wchar_t *);
__declspec(dllimport) int __cdecl _Link(const wchar_t *, const wchar_t *);
__declspec(dllimport) int __cdecl _Symlink(const wchar_t *, const wchar_t *);
__declspec(dllimport) int __cdecl _Resize(const wchar_t *, unsigned long long);
__declspec(dllimport) int __cdecl _Equivalent(const wchar_t *, const wchar_t *);
__declspec(dllimport) unsigned long long __cdecl _Hard_links(const wchar_t *);
struct fs_space_info { unsigned long long capacity, free, available; };
__declspec(dllimport) fs_space_info __cdecl _Statvfs(const wchar_t *);
/* __crt* */
__declspec(dllimport) int __cdecl __crtCompareStringW(const wchar_t *, unsigned long, const wchar_t *, int, const wchar_t *, int);
__declspec(dllimport) int __cdecl __crtCompareStringA(const wchar_t *, unsigned long, const char *, int, const char *, int, int);
__declspec(dllimport) int __cdecl __crtCompareStringEx(const wchar_t *, unsigned long, const wchar_t *, int, const wchar_t *, int);
__declspec(dllimport) int __cdecl __crtLCMapStringW(const wchar_t *, unsigned long, const wchar_t *, int, wchar_t *, int);
__declspec(dllimport) int __cdecl __crtLCMapStringA(const wchar_t *, unsigned long, const char *, int, char *, int, int, int);
__declspec(dllimport) int __cdecl __crtLCMapStringEx(const wchar_t *, unsigned long, const wchar_t *, int, wchar_t *, int);
__declspec(dllimport) int __cdecl __crtGetLocaleInfoEx(const wchar_t *, unsigned long, wchar_t *, int);
__declspec(dllimport) int __cdecl __crtIsPackagedApp(void);
__declspec(dllimport) unsigned long long __cdecl __crtGetTickCount64(void);
__declspec(dllimport) unsigned long __cdecl __crtGetCurrentProcessorNumber(void);
__declspec(dllimport) void __cdecl __crtFlushProcessWriteBuffers(void);
__declspec(dllimport) void __cdecl __crtGetSystemTimePreciseAsFileTime(unsigned long long *);
__declspec(dllimport) void *__cdecl __crtCreateEventExW(void *, const wchar_t *, unsigned long, unsigned long);
__declspec(dllimport) void *__cdecl __crtCreateSemaphoreExW(void *, long, long, const wchar_t *, unsigned long, unsigned long);
__declspec(dllimport) int __cdecl __crtInitializeCriticalSectionEx(void *, unsigned long, unsigned long);
__declspec(dllimport) int __cdecl __crtInitOnceExecuteOnce(void **, int (__stdcall *)(void **, void *, void **), void *, void **);
__declspec(dllimport) void *__cdecl __crtCreateThreadpoolTimer(void (__stdcall *)(void *, void *, void *), void *, void *);
__declspec(dllimport) void __cdecl __crtSetThreadpoolTimer(void *, unsigned long long *, unsigned long, unsigned long);
__declspec(dllimport) void __cdecl __crtWaitForThreadpoolTimerCallbacks(void *, int);
__declspec(dllimport) void __cdecl __crtCloseThreadpoolTimer(void *);
__declspec(dllimport) void *__cdecl __crtCreateThreadpoolWait(void (__stdcall *)(void *, void *, void *, unsigned long), void *, void *);
__declspec(dllimport) void __cdecl __crtSetThreadpoolWait(void *, void *, unsigned long long *);
__declspec(dllimport) void __cdecl __crtCloseThreadpoolWait(void *);
__declspec(dllimport) int __cdecl __crtGetFileInformationByHandleEx(void *, int, void *, unsigned long);
__declspec(dllimport) int __cdecl __crtSetFileInformationByHandle(void *, int, void *, unsigned long);
__declspec(dllimport) unsigned char __cdecl __crtCreateSymbolicLinkW(const wchar_t *, const wchar_t *, unsigned long);
__declspec(dllimport) void __cdecl __set_stl_sync_api_mode(int);
/* tzdb (msvcp140_atomic_wait) */
struct tzdb_time_zones_info { int err; const char *version; size_t count; const char **names; const char **links; };
struct tzdb_current_zone_info { int err; const char *name; };
struct tzdb_sys_info { int err; double begin, end; int offset, save; const char *abbrev; };
struct tzdb_leap_info { unsigned short year, month, day, hour, negative, reserved; };
__declspec(dllimport) tzdb_time_zones_info *__stdcall __std_tzdb_get_time_zones();
__declspec(dllimport) void __stdcall __std_tzdb_delete_time_zones(tzdb_time_zones_info *);
__declspec(dllimport) tzdb_current_zone_info *__stdcall __std_tzdb_get_current_zone();
__declspec(dllimport) void __stdcall __std_tzdb_delete_current_zone(tzdb_current_zone_info *);
__declspec(dllimport) tzdb_sys_info *__stdcall __std_tzdb_get_sys_info(const char *, size_t, double);
__declspec(dllimport) void __stdcall __std_tzdb_delete_sys_info(tzdb_sys_info *);
__declspec(dllimport) tzdb_leap_info *__stdcall __std_tzdb_get_leap_seconds(size_t, size_t *);
__declspec(dllimport) void __stdcall __std_tzdb_delete_leap_seconds(tzdb_leap_info *);
}
namespace std {
struct time_base : locale::facet {
    enum dateorder { no_order, dmy, mdy, ymd, ydm };
    __declspec(dllimport) time_base(size_t = 0);
    __declspec(dllimport) ~time_base() noexcept;
};
}
namespace stdext { class exception; }
namespace std { __declspec(dllimport) extern void (__cdecl *_Raise_handler)(const stdext::exception &); }
namespace std { __declspec(dllimport) double __cdecl _XLgamma(double); __declspec(dllimport) float __cdecl _XLgamma(float); }

static void *make_file(const wchar_t *name, unsigned long bytes)
{
    void *h = CreateFileW(name, 0xC0000000, 7, nullptr, 2 /* CREATE_ALWAYS */, 0, nullptr);
    unsigned long done = 0;
    if (h != (void *)-1 && bytes) WriteFile(h, "0123456789abcdef", bytes, &done, nullptr);
    return h;
}

static void test_filesystem()
{
    wchar_t old_dir[260], tmp[260], name[260];
    GetCurrentDirectoryW(260, old_dir);
    GetTempPathW(260, tmp);
    CHECK(SetCurrentDirectoryW(tmp));
    int perms, err, type;

    /* _Make_dir: 1 created, 0 existing, -1 error */
    CHECK(_Make_dir(L"tt_fs", nullptr) == 1);
    CHECK(_Make_dir(L"tt_fs", nullptr) == 0);
    CHECK(_Make_dir(L"tt_fs\\no\\such", nullptr) == -1);
    CHECK(_Make_dir(L"tt_fs\\sub", nullptr) == 1 && _Make_dir(L"tt_fs\\empty", nullptr) == 1);
    CloseHandle(make_file(L"tt_fs\\f1", 5));
    CloseHandle(make_file(L"tt_fs\\f2", 0));
    SetFileAttributesW(L"tt_fs\\f2", 1 /* READONLY */);

    /* _Stat/_Lstat: type and permissions */
    perms = 0x1234;
    CHECK(_Stat(L"tt_fs", &perms) == 2 && perms == 0777);
    CHECK(_Stat(L"tt_fs\\f1", &perms) == 1 && perms == 0777);
    CHECK(_Stat(L"tt_fs/f2", &perms) == 1 && perms == 0555);
    CHECK(_Lstat(L"tt_fs\\f2", &perms) == 1 && perms == 0555 && _Lstat(L"tt_fs", nullptr) == 2);
    perms = 0x1234;
    CHECK(_Stat(L"tt_fs\\ne", &perms) == -1 && perms == 0x1234);
    CHECK_B(_Stat(nullptr, &perms) == -1 && perms == 0x1234);
    CHECK(_Stat(L"tt_fs\\ne\\deeper", nullptr) == -1);
    CHECK(_Lstat(L"tt_fs\\ne", &perms) == -1 && perms == 0x1234);

    /* _File_size, _Last_write_time, _Set_last_write_time */
    CHECK(_File_size(L"tt_fs\\f1") == 5 && _File_size(L"tt_fs\\f2") == 0);
    CHECK(_File_size(L"tt_fs\\ne") == ~0ull);
    unsigned long long now;
    GetSystemTimeAsFileTime(&now);
    long long unix_now = (long long)now - 116444736000000000LL, t = _Last_write_time(L"tt_fs\\f1");
    CHECK(t > unix_now - 600000000LL && t <= unix_now + 600000000LL);
    CHECK(_Last_write_time(L"tt_fs\\ne") == -1);
    CHECK(_Set_last_write_time(L"tt_fs\\f1", 15000000000000000LL) != 0 && _Last_write_time(L"tt_fs\\f1") == 15000000000000000LL);
    CHECK(_Set_last_write_time(L"tt_fs\\ne", 15000000000000000LL) == 0);

    /* _Chmod: the write bits map onto the read-only attribute */
    CHECK(_Chmod(L"tt_fs\\f1", 0444) == 0 && _Stat(L"tt_fs\\f1", &perms) == 1 && perms == 0555);
    CHECK(_Chmod(L"tt_fs\\f1", 0644) == 0 && _Stat(L"tt_fs\\f1", &perms) == 1 && perms == 0777);
    CHECK(_Chmod(L"tt_fs\\ne", 0644) == -1);

    /* _Open_dir/_Read_dir/_Close_dir: every entry once, no "." or ".." */
    wchar_t first[260], next[260] = { 'x' };
    int n_f1 = 0, n_f2 = 0, n_sub = 0, n_empty = 0, n_other = 0;
    err = type = 0x1234;
    void *d = _Open_dir(first, L"tt_fs", err, type);
    CHECK(d != nullptr && err == 0);
    for (wchar_t *e = first; d && *e; e = _Read_dir(next, d, type)) {
        if (!wcscmp(e, L"f1")) { n_f1++; CHECK(type == 1); }
        else if (!wcscmp(e, L"f2")) { n_f2++; CHECK(type == 1); }
        else if (!wcscmp(e, L"sub")) { n_sub++; CHECK(type == 2); }
        else if (!wcscmp(e, L"empty")) { n_empty++; CHECK(type == 2); }
        else n_other++;
    }
    CHECK(type == 8 && !next[0]);                         /* the end: "" and file_type::unknown */
    CHECK(n_f1 == 1 && n_f2 == 1 && n_sub == 1 && n_empty == 1 && n_other == 0);
    _Close_dir(d);
    err = type = 0x1234; first[0] = 'x';
    CHECK(_Open_dir(first, L"tt_fs\\ne", err, type) == nullptr && err == 161 /* ERROR_BAD_PATHNAME */ && type == 0x1234 && !first[0]);
    err = type = 0x1234; first[0] = 'x';
    CHECK(_Open_dir(first, L"tt_fs\\empty", err, type) == nullptr && err == 0 && type == 8 && !first[0]);
    _Close_dir(nullptr);

    /* _Current_get/_Current_set, _Temp_get, _Symlink_get */
    CHECK(_Current_get(name) && GetCurrentDirectoryW(260, next) && !wcscmp(name, next));
    CHECK(_Current_set(L"tt_fs\\sub") && GetCurrentDirectoryW(260, next) && wcscmp(name, next) && _Current_set(name));
    CHECK(!_Current_set(L"tt_fs\\ne"));
    CHECK(_Temp_get(name) == name && !wcscmp(name, tmp));
    name[0] = 'x';
    CHECK(_Symlink_get(name, L"tt_fs\\f1") == name && !name[0]);

    /* _Copy_file, _Rename, _Resize: 0 or the Win32 error */
    CHECK(_Copy_file(L"tt_fs\\f1", L"tt_fs\\f3") == 0 && _File_size(L"tt_fs\\f3") == 5);
    CHECK(_Copy_file(L"tt_fs\\ne", L"tt_fs\\f4") == 2 && _Stat(L"tt_fs\\f4", nullptr) == -1);
    CHECK(_Rename(L"tt_fs\\f3", L"tt_fs\\f4") == 0 && _Stat(L"tt_fs\\f3", nullptr) == -1 && _File_size(L"tt_fs\\f4") == 5);
    CHECK(_Rename(L"tt_fs\\ne", L"tt_fs\\f5") == 2);
    CHECK(_Resize(L"tt_fs\\f4", 100) == 0 && _File_size(L"tt_fs\\f4") == 100);
    CHECK(_Resize(L"tt_fs\\f4", 1) == 0 && _File_size(L"tt_fs\\f4") == 1);
    CHECK(_Resize(L"tt_fs\\ne", 1) == 2);

    /* _Link, _Hard_links, _Equivalent */
    CHECK(_Link(L"tt_fs\\f1", L"tt_fs\\f1h") == 0 && _Hard_links(L"tt_fs\\f1") == 2 && _Hard_links(L"tt_fs\\f2") == 1);
    CHECK(_Equivalent(L"tt_fs\\f1", L"tt_fs\\f1h") == 1 && _Equivalent(L"tt_fs\\f1", L"tt_fs\\f2") == 0);
    CHECK(_Equivalent(L"tt_fs", L"tt_fs\\sub\\..") == 1);
    CHECK(_Equivalent(L"tt_fs\\f1", L"tt_fs\\ne") == 0 && _Equivalent(L"tt_fs\\ne", L"tt_fs\\ne2") == -1);
    CHECK(_Link(L"tt_fs\\ne", L"tt_fs\\ne2") == 2 && _Hard_links(L"tt_fs\\ne") == ~0ull);
    CHECK_B(_Link(nullptr, L"tt_fs\\x") == 87);                       /* Microsoft's crashes in wcsnlen */
    CHECK(_Link(L"tt_fs\\f1", L"tt_fs\\f2") == 183);     /* ERROR_ALREADY_EXISTS */

    /* _Symlink: Win11 GetFileAttributesExW reports FILE_ATTRIBUTE_REPARSE_POINT with size 0 on Windows-made symlinks,
     * so Microsoft's msvcp140!_File_size returns 0; opening the symlink reaches the target of size 5. */
    CHECK(_Symlink(L"f1", L"tt_fs\\f1s") == 0 && _Stat(L"tt_fs\\f1s", &perms) == 1 && _File_size(L"tt_fs\\f1s") == 0);
    {
        void *hf = CreateFileW(L"tt_fs\\f1s", 0x80000000u, 7, nullptr, 3, 0, nullptr);
        struct { long long alloc, eof; unsigned long links; unsigned char del, dir; } linfo = {};
        CHECK(hf != (void *)-1 && __crtGetFileInformationByHandleEx(hf, 1, &linfo, sizeof linfo) && linfo.eof == 5);
        if (hf != (void *)-1) CloseHandle(hf);
    }
    CHECK_B(_Symlink(nullptr, L"tt_fs\\x") == 87);                   /* Microsoft's crashes in wcsnlen */
    CHECK(_Symlink(L"f1", L"tt_fs\\f2") == 183);

    /* _Statvfs */
    fs_space_info si = _Statvfs(L"tt_fs");
    CHECK(si.capacity != ~0ull && si.capacity > 0 && si.available <= si.capacity && si.free <= si.capacity);
    si = _Statvfs(L"tt_fs\\ne\\deeper");
    CHECK(si.capacity == ~0ull && si.free == ~0ull && si.available == ~0ull);

    /* _Unlink, _Remove_dir */
    CHECK(_Unlink(L"tt_fs\\f1s") == 0 && _Unlink(L"tt_fs\\f1h") == 0 && _Unlink(L"tt_fs\\f4") == 0 && _Unlink(L"tt_fs\\f1") == 0);
    CHECK(_Unlink(L"tt_fs\\f1") == 2);
    int ro = _Unlink(L"tt_fs\\f2");
    CHECK_B(ro == 5);                                     /* read-only: ERROR_ACCESS_DENIED (Microsoft's deletes it) */
    SetFileAttributesW(L"tt_fs\\f2", 0x80);
    int again = _Unlink(L"tt_fs\\f2");
    CHECK(ro == 0 ? again == 2 : again == 0);
    CHECK(!_Remove_dir(L"tt_fs"));                         /* not empty */
    CHECK(_Remove_dir(L"tt_fs\\sub") && _Remove_dir(L"tt_fs\\empty") && _Remove_dir(L"tt_fs"));
    CHECK(!_Remove_dir(L"tt_fs"));
    SetCurrentDirectoryW(old_dir);
}

static int __stdcall once_ok(void **, void *p, void **ctx) { ++*(int *)p; if (ctx) *ctx = (void *)0x40; return 1; }
static int __stdcall once_fail(void **, void *p, void **) { ++*(int *)p; return 0; }
static void __stdcall timer_cb(void *, void *ctx, void *) { SetEvent(ctx); }
static void __stdcall wait_cb(void *, void *ctx, void *, unsigned long result) { if (result == 0) SetEvent(ctx); }
static void test_crt_wrappers()
{
    /* CompareString: counts stop at a NUL, A converts in the locale's code page */
    CHECK(__crtCompareStringW(L"en-US", 0, L"abc", 3, L"abd", 3) == 1 && __crtCompareStringW(L"en-US", 0, L"abc", -1, L"abc", -1) == 2);
    CHECK(__crtCompareStringW(L"en-US", 0, L"ab\0x", 4, L"ab\0y", 4) == 2);
    CHECK(__crtCompareStringW(L"en-US", 1 /* NORM_IGNORECASE */, L"ABC", -1, L"abc", -1) == 2);
    CHECK(__crtCompareStringEx(L"en-US", 0, L"b", 1, L"a", 1) == 3 && __crtCompareStringEx(L"en-US", 0, L"ab\0x", 4, L"ab\0y", 4) == 1);
    SetLastError(0xdeadbeef);
    CHECK_B(__crtCompareStringW(L"en-US", 0, nullptr, 3, L"abc", 3) == 0 && GetLastError() == 87);   /* Microsoft's crashes in wcsnlen */
    SetLastError(0xdeadbeef);
    CHECK(__crtCompareStringEx(L"en-US", 0, nullptr, 3, L"abc", 3) == 0 && GetLastError() == 87);
    CHECK(__crtCompareStringA(L"en-US", 1, "ABC", -1, "abc", -1, 0) == 2 && __crtCompareStringA(L"en-US", 0, "abc", 3, "abd", 3, 0) == 1);
    CHECK(__crtCompareStringA(L"en-US", 1, "\xe9t\xe9", -1, "\xc9T\xc9", -1, 1252) == 2);
    CHECK(__crtCompareStringA(L"en-US", 0, "ab\0x", 4, "ab\0y", 4, 0) == 2);
    CHECK(__crtCompareStringA(L"en-US", 0, "", 0, "a", 1, 0) == 1 && __crtCompareStringA(L"en-US", 0, "a", 1, "", 0, 0) == 3);

    /* LCMapString */
    wchar_t w[16];
    char a[16];
    CHECK(__crtLCMapStringW(L"en-US", 0x200 /* LCMAP_UPPERCASE */, L"abc", -1, w, 16) == 4 && !wcscmp(w, L"ABC"));
    CHECK_B(__crtLCMapStringW(L"en-US", 0x100 /* LCMAP_LOWERCASE */, L"ABc\0D", 5, w, 16) == 3 && w[0] == 'a' && w[2] == 'c');
    CHECK(__crtLCMapStringEx(L"en-US", 0x200, L"xy", 2, w, 16) == 2 && w[0] == 'X' && w[1] == 'Y');
    SetLastError(0xdeadbeef);
    CHECK(__crtLCMapStringW(L"en-US", 0x200, L"abcdef", -1, w, 3) == 0 && GetLastError() == 122);
    SetLastError(0xdeadbeef);
    CHECK(__crtLCMapStringEx(L"en-US", 0x200, L"abcdef", -1, w, 3) == 0 && GetLastError() == 122);
    memset(a, 0, sizeof a);
    CHECK(__crtLCMapStringA(L"en-US", 0x200, "abc", 3, a, 16, 0, 0) == 3 && !strcmp(a, "ABC"));
    CHECK(__crtLCMapStringA(L"en-US", 0x200, "abc", -1, nullptr, 0, 0, 0) == 4);
    CHECK(__crtLCMapStringA(L"en-US", 0x200, "\xe9", 1, a, 16, 1252, 0) == 1 && a[0] == '\xc9');
    CHECK(__crtLCMapStringA(L"en-US", 0x200, "abcdef", 6, a, 3, 0, 0) == 0);

    /* GetLocaleInfoEx */
    CHECK(__crtGetLocaleInfoEx(L"en-US", 0x1001 /* LOCALE_SENGLISHLANGUAGENAME */, w, 16) == 8 && !wcscmp(w, L"English"));
    SetLastError(0xdeadbeef);
    CHECK(__crtGetLocaleInfoEx(L"en-US", 0x1001, w, 3) == 0 && GetLastError() == 122);

    /* small forwarders */
    CHECK(__crtIsPackagedApp() == 0);
    CHECK(__crtGetTickCount64() > 0 && __crtGetCurrentProcessorNumber() < 4096);
    __crtFlushProcessWriteBuffers();
    __set_stl_sync_api_mode(0);
    __set_stl_sync_api_mode(1);
    unsigned long long precise = 0, coarse;
    __crtGetSystemTimePreciseAsFileTime(&precise);
    GetSystemTimeAsFileTime(&coarse);
    CHECK(precise > coarse - 10000000ull && precise < coarse + 10000000ull);

    /* events and semaphores */
    void *ev = __crtCreateEventExW(nullptr, nullptr, 2 /* CREATE_EVENT_INITIAL_SET */, 0x1F0003);
    CHECK(ev && WaitForSingleObject(ev, 0) == 0 && WaitForSingleObject(ev, 0) == 258);   /* auto-reset */
    CloseHandle(ev);
    void *sem = __crtCreateSemaphoreExW(nullptr, 1, 2, L"tt_crt_sem", 0, 0x1F0003);
    CHECK(sem && WaitForSingleObject(sem, 0) == 0 && WaitForSingleObject(sem, 0) == 258);
    SetLastError(0xdeadbeef);
    CHECK(__crtCreateEventExW(nullptr, L"tt_crt_sem", 0, 0x1F0003) == nullptr && GetLastError() == 6);   /* a semaphore has the name */
    CloseHandle(sem);
    SetLastError(0xdeadbeef);
    CHECK(__crtCreateSemaphoreExW(nullptr, 3, 2, nullptr, 0, 0x1F0003) == nullptr && GetLastError() == 87);

    /* critical sections, init once */
    void *cs[8] = {};
    CHECK(__crtInitializeCriticalSectionEx(cs, 4000, 0) != 0);
    void *once = nullptr, *ctx = nullptr;
    int calls = 0;
    CHECK(__crtInitOnceExecuteOnce(&once, once_ok, &calls, &ctx) && calls == 1 && ctx == (void *)0x40);
    CHECK(__crtInitOnceExecuteOnce(&once, once_ok, &calls, &ctx) && calls == 1);
    void *once2 = nullptr;
    CHECK(!__crtInitOnceExecuteOnce(&once2, once_fail, &calls, nullptr) && calls == 2);
    CHECK(__crtInitOnceExecuteOnce(&once2, once_ok, &calls, nullptr) && calls == 3);   /* a failed one runs again */

    /* thread pool timer and wait */
    void *fired = CreateEventA(nullptr, 0, 0, nullptr);
    void *timer = __crtCreateThreadpoolTimer(timer_cb, fired, nullptr);
    CHECK(timer != nullptr);
    unsigned long long due = (unsigned long long)-100000;   /* 10 ms, relative */
    __crtSetThreadpoolTimer(timer, &due, 0, 0);
    CHECK(WaitForSingleObject(fired, 5000) == 0);
    __crtWaitForThreadpoolTimerCallbacks(timer, 1);
    __crtCloseThreadpoolTimer(timer);
    void *signal = CreateEventA(nullptr, 1, 0, nullptr);
    void *w8 = __crtCreateThreadpoolWait(wait_cb, fired, nullptr);
    CHECK(w8 != nullptr);
    __crtSetThreadpoolWait(w8, signal, nullptr);
    SetEvent(signal);
    CHECK(WaitForSingleObject(fired, 5000) == 0);
    __crtCloseThreadpoolWait(w8);
    CloseHandle(signal); CloseHandle(fired);

    /* file information */
    wchar_t tmp[260], path[300];
    GetTempPathW(260, tmp);
    int n = 0; while (tmp[n]) { path[n] = tmp[n]; n++; }
    const wchar_t *leaf = L"tt_crt_file";
    for (int i = 0; leaf[i]; i++) path[n++] = leaf[i];
    path[n] = 0;
    void *f = make_file(path, 7);
    struct { long long alloc, eof; unsigned long links; unsigned char del, dir; } std_info = {};
    CHECK(__crtGetFileInformationByHandleEx(f, 1 /* FileStandardInfo */, &std_info, sizeof std_info) && std_info.eof == 7 && std_info.links == 1 && !std_info.dir);
    SetLastError(0xdeadbeef);
    CHECK(!__crtGetFileInformationByHandleEx(f, 1, &std_info, 4) && GetLastError() == 24);   /* ERROR_BAD_LENGTH */
    long long eof = 3;
    CHECK(__crtSetFileInformationByHandle(f, 6 /* FileEndOfFileInfo */, &eof, sizeof eof));
    CHECK(__crtGetFileInformationByHandleEx(f, 1, &std_info, sizeof std_info) && std_info.eof == 3);
    SetLastError(0xdeadbeef);
    CHECK(!__crtSetFileInformationByHandle((void *)-1, 6, &eof, sizeof eof) && GetLastError() == 6);
    CloseHandle(f);
    path[n] = 's'; path[n + 1] = 0;
    CHECK(__crtCreateSymbolicLinkW(path, L"tt_crt_file", 0) && _File_size(path) == 0);
    {
        void *hf = CreateFileW(path, 0x80000000u, 7, nullptr, 3, 0, nullptr);
        struct { long long alloc, eof; unsigned long links; unsigned char del, dir; } linfo = {};
        CHECK(hf != (void *)-1 && __crtGetFileInformationByHandleEx(hf, 1, &linfo, sizeof linfo) && linfo.eof == 3);
        if (hf != (void *)-1) CloseHandle(hf);
    }
    SetLastError(0xdeadbeef);
    CHECK(!__crtCreateSymbolicLinkW(path, L"tt_crt_file", 0) && GetLastError() == 183);
    _Unlink(path);
    path[n] = 0;
    _Unlink(path);
}

static void test_time_base()
{
    void *msvcp = GetModuleHandleA("msvcp140.dll");
    {
        std::time_base tb(3);
        CHECK(*(void **)&tb == GetProcAddress(msvcp, "??_7time_base@std@@6B@") && tb.refs() == 3);
    }
    {
        std::time_base tb;
        CHECK(tb.refs() == 0 && std::time_base::ymd == 3);
    }
    /* _Raise_handler (NULL by default), _XLgamma */
    CHECK(std::_Raise_handler == nullptr);
    double lg = std::_XLgamma(5.0);
    CHECK(lg > 3.178053 && lg < 3.178054);                /* ln(24) */
    float lgf = std::_XLgamma(0.5f);
    CHECK(lgf > 0.57236f && lgf < 0.57237f);              /* ln(sqrt(pi)) */
    CHECK(std::_XLgamma(0.0) > 1e308);                    /* a pole: +inf */

    /* the header-only facets: only their locale::id objects (unassigned: 0) and moneypunct::intl */
    static const char *const ids[] = { "?id@?$collate@D@std@@2V0locale@2@A", "?id@?$collate@_W@std@@2V0locale@2@A",
        "?id@?$messages@G@std@@2V0locale@2@A", "?id@?$money_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@2V0locale@2@A",
        "?id@?$money_put@_WV?$ostreambuf_iterator@_WU?$char_traits@_W@std@@@std@@@std@@2V0locale@2@A",
        "?id@?$moneypunct@D$00@std@@2V0locale@2@A", "?id@?$moneypunct@D$0A@@std@@2V0locale@2@A" };
    void *seen[7];
    for (int i = 0; i < 7; i++) {
        seen[i] = GetProcAddress(msvcp, ids[i]);
        CHECK_B(seen[i] && *(size_t *)seen[i] == 0);
        for (int j = 0; j < i; j++) CHECK(seen[i] != seen[j]);
    }
    const bool *intl_t = (const bool *)GetProcAddress(msvcp, "?intl@?$moneypunct@_W$00@std@@2_NB");
    const bool *intl_f = (const bool *)GetProcAddress(msvcp, "?intl@?$moneypunct@_W$0A@@std@@2_NB");
    CHECK(intl_t && *intl_t && intl_f && !*intl_f);
    CHECK(!GetProcAddress(msvcp, "?do_compare@?$collate@D@std@@MEBAHPEBD000@Z"));   /* inline in the headers: not exported */
}

static bool near(double a, double b) { double d = a - b; if (d < 0) d = -d; double m = b < 0 ? -b : b; return d <= 1e-9 * (m > 1 ? m : 1); }
static bool nearf(float a, double b) { double d = a - b; if (d < 0) d = -d; double m = b < 0 ? -b : b; return d <= 1e-5 * (m > 1 ? m : 1); }
static void test_special_math()
{
    void *m = LoadLibraryA("msvcp140_2.dll");
    CHECK(m != nullptr);
#define SMF(name, type) ((type)GetProcAddress(m, "__std_smf_" #name))
    typedef double (__cdecl *f_uud)(unsigned, unsigned, double);
    typedef double (__cdecl *f_ud)(unsigned, double);
    typedef double (__cdecl *f_d)(double);
    typedef double (__cdecl *f_dd)(double, double);
    typedef double (__cdecl *f_ddd)(double, double, double);
    typedef float (__cdecl *f_udf)(unsigned, float);
    typedef float (__cdecl *f_df)(float);
    typedef float (__cdecl *f_ddf)(float, float);
    typedef float (__cdecl *f_dddf)(float, float, float);
    const double pi = 3.14159265358979323846;
    volatile double big = 1e308;
    double inf = big * 10, nan = inf - inf;
    /* known values */
    CHECK(near(SMF(assoc_laguerre, f_uud)(2, 1, 0.5), 1.625));
    CHECK(near(SMF(assoc_legendre, f_uud)(1, 1, 0.5), 0.8660254037844386));   /* no Condon-Shortley phase */
    CHECK(near(SMF(beta, f_dd)(2, 3), 1.0 / 12));
    CHECK(near(SMF(comp_ellint_1, f_d)(0), pi / 2) && near(SMF(comp_ellint_2, f_d)(0), pi / 2) && near(SMF(comp_ellint_3, f_dd)(0, 0), pi / 2));
    CHECK(near(SMF(cyl_bessel_i, f_dd)(0, 0), 1) && near(SMF(cyl_bessel_j, f_dd)(0, 1), 0.7651976865579666));
    CHECK(near(SMF(cyl_bessel_k, f_dd)(0.5, 1), 0.4610685044478946) && near(SMF(cyl_neumann, f_dd)(0.5, 1), -0.4310988680183761));
    CHECK(near(SMF(ellint_1, f_dd)(0, 1), 1) && near(SMF(ellint_2, f_dd)(0, 1), 1) && near(SMF(ellint_3, f_ddd)(0, 0, 1), 1));
    CHECK(near(SMF(ellint_1, f_dd)(1, 0.5), 0.5222381032811459));           /* k = 1: asinh(tan(phi)) */
    CHECK(near(SMF(expint, f_d)(1), 1.8951178163559368) && near(SMF(hermite, f_ud)(3, 2), 40));
    CHECK(near(SMF(hypot3, f_ddd)(2, 3, 6), 7) && near(SMF(laguerre, f_ud)(2, 0.5), 0.125) && near(SMF(legendre, f_ud)(2, 0.5), -0.125));
    CHECK(near(SMF(riemann_zeta, f_d)(2), pi * pi / 6) && near(SMF(sph_bessel, f_ud)(0, 1), 0.8414709848078965));
    CHECK(near(SMF(sph_legendre, f_uud)(1, 1, 1), -0.2907233022010112) && near(SMF(sph_neumann, f_ud)(0, 1), -0.5403023058681398));
    CHECK(nearf(SMF(hermitef, f_udf)(3, 2.0f), 40) && nearf(SMF(cyl_bessel_jf, f_ddf)(0, 1), 0.7651976865579666));
    CHECK(nearf(SMF(hypot3f, f_dddf)(2, 3, 6), 7) && nearf(SMF(comp_ellint_1f, f_df)(0), pi / 2));
    /* domain errors are NaN, poles infinities (Microsoft's Boost policy) */
    double r;
    r = SMF(laguerre, f_ud)(2, -1); CHECK_B(r != r);
    r = SMF(assoc_laguerre, f_uud)(2, 1, -1); CHECK_B(r != r);
    r = SMF(legendre, f_ud)(2, 1.5); CHECK(r != r);
    r = SMF(assoc_legendre, f_uud)(1, 1, 2); CHECK(r != r);
    r = SMF(beta, f_dd)(-1, 2); CHECK(r != r);
    r = SMF(comp_ellint_2, f_d)(1.5); CHECK(r != r);
    r = SMF(comp_ellint_3, f_dd)(1.5, 0.5); CHECK(r != r);
    r = SMF(cyl_bessel_i, f_dd)(-1, 1); CHECK_B(r != r);
    r = SMF(cyl_bessel_j, f_dd)(1, -1); CHECK_B(r != r);
    r = SMF(cyl_bessel_k, f_dd)(-1, 1); CHECK_B(r != r);
    r = SMF(cyl_neumann, f_dd)(1, -1); CHECK(r != r);
    r = SMF(ellint_1, f_dd)(1.5, 0.5); CHECK_B(r != r);
    r = SMF(ellint_2, f_dd)(1.5, 0.5); CHECK_B(r != r);
    r = SMF(ellint_3, f_ddd)(0.5, 2, 1); CHECK(r != r);
    r = SMF(sph_bessel, f_ud)(1, -1); CHECK(r != r);
    r = SMF(sph_neumann, f_ud)(1, -1); CHECK(r != r);
    r = SMF(hermite, f_ud)(2, nan); CHECK(r != r);
    float rf = SMF(cyl_bessel_jf, f_ddf)(-1, 1); CHECK_B(rf != rf);
    rf = SMF(laguerref, f_udf)(1, -1); CHECK_B(rf != rf);
    CHECK_B(SMF(comp_ellint_1, f_d)(1) == inf && SMF(comp_ellint_1, f_d)(-1) == inf && SMF(comp_ellint_3, f_dd)(0.5, 1) == inf);
    CHECK_B(SMF(riemann_zeta, f_d)(1) == inf && SMF(expint, f_d)(0) == -inf && SMF(cyl_bessel_k, f_dd)(1, 0) == inf);
    CHECK(SMF(sph_neumann, f_ud)(1, 0) == -inf);
#undef SMF
}

static void test_tzdb()
{
    tzdb_time_zones_info *z = __std_tzdb_get_time_zones();
    CHECK(z && z->err == 0 && z->version && strlen(z->version) >= 5 && z->count > 400);
    bool berlin = false, eastern = false, sorted = true;
    for (size_t i = 0; z && i < z->count; i++) {
        if (!strcmp(z->names[i], "Europe/Berlin")) berlin = z->links[i] == nullptr;
        if (!strcmp(z->names[i], "US/Eastern")) eastern = z->links[i] && !strcmp(z->links[i], "America/New_York");
        if (i && strcmp(z->names[i - 1], z->names[i]) >= 0) sorted = false;
    }
    CHECK(berlin && eastern && sorted);
    __std_tzdb_delete_time_zones(z);

    tzdb_current_zone_info *c = __std_tzdb_get_current_zone();
    CHECK(c && c->err == 0 && c->name && c->name[0]);
    __std_tzdb_delete_current_zone(c);

    /* 2024-07-01T00:00Z in Berlin: CEST from 2024-03-31T01:00Z to 2024-10-27T01:00Z */
    tzdb_sys_info *s = __std_tzdb_get_sys_info("Europe/Berlin", 13, 1719792000000.0);
    CHECK(s && s->err == 0 && s->offset == 7200000 && s->save == 3600000);
    CHECK(s && s->begin == 1711846800000.0 && s->end == 1729990800000.0 && s->abbrev && s->abbrev[0]);
    __std_tzdb_delete_sys_info(s);
    s = __std_tzdb_get_sys_info("America/New_York_and_more", 16, 1704067200000.0);   /* only the length counts; winter */
    CHECK_B(s && s->err == 0 && s->offset == -18000000 && s->save == 0 && s->abbrev && !strcmp(s->abbrev, "EST"));
    __std_tzdb_delete_sys_info(s);
    s = __std_tzdb_get_sys_info("Etc/UTC", 7, 0);
    CHECK(s && s->err == 0 && s->offset == 0 && s->save == 0 && s->begin < -1e300 && s->end > 1e300);   /* no transitions */
    __std_tzdb_delete_sys_info(s);
    s = __std_tzdb_get_sys_info("\xff\xfe", 2, 0);       /* not UTF-8 */
    CHECK_B(s && s->err == 2);
    __std_tzdb_delete_sys_info(s);

    /* leap seconds: from the registry like Windows; none unless the value exists */
    void *adv = LoadLibraryA("advapi32.dll");
    typedef long (__stdcall *create_t)(void *, const wchar_t *, unsigned long, wchar_t *, unsigned long, unsigned long, void *, void **, unsigned long *);
    typedef long (__stdcall *set_t)(void *, const wchar_t *, unsigned long, unsigned long, const void *, unsigned long);
    typedef long (__stdcall *delkey_t)(void *, const wchar_t *);
    typedef long (__stdcall *close_t)(void *);
    void *hklm = (void *)(long long)(long)0x80000002, *key = nullptr;
    const wchar_t *kname = L"SYSTEM\\CurrentControlSet\\Control\\LeapSecondInformation";
    ((delkey_t)GetProcAddress(adv, "RegDeleteKeyW"))(hklm, kname);
    size_t n = 99;
    CHECK(__std_tzdb_get_leap_seconds(0, &n) == nullptr && n == 0);
    CHECK(((create_t)GetProcAddress(adv, "RegCreateKeyExW"))(hklm, kname, 0, nullptr, 0, 0xF003F, nullptr, &key, nullptr) == 0);
    tzdb_leap_info rec[2] = { { 2030, 6, 30, 23, 0, 0 }, { 2031, 12, 31, 23, 1, 0 } };
    CHECK(((set_t)GetProcAddress(adv, "RegSetValueExW"))(key, L"LeapSeconds", 0, 3 /* REG_BINARY */, rec, sizeof rec) == 0);
    tzdb_leap_info *l = __std_tzdb_get_leap_seconds(0, &n);
    CHECK(l && n == 2 && l[0].year == 2030 && l[0].month == 6 && l[1].negative == 1 && l[1].day == 31);
    __std_tzdb_delete_leap_seconds(l);
    CHECK(__std_tzdb_get_leap_seconds(2, &n) == nullptr && n == 2);    /* nothing new */
    ((close_t)GetProcAddress(adv, "RegCloseKey"))(key);
    ((delkey_t)GetProcAddress(adv, "RegDeleteKeyW"))(hklm, kname);
}

int main(void)
{
    const char *cl = GetCommandLineA(), *nat = strstr(cl, " native");   /* no CRT: no argv */
    native = nat && !nat[7];
    char path[260];
    void *h = GetModuleHandleA("msvcp140.dll");           /* builtin (no file next to the program) or the prefix's */
    CHECK(h && GetModuleFileNameA(h, path, sizeof path) && strstr(path, "system32") != nullptr);
    if (native) {                                         /* really the prefix's file */
        CHECK(GetFileAttributesA(path) != 0xFFFFFFFF);
        CHECK(GetProcAddress(h, "?_Getcvt@_Locinfo@std@@QEBA?AU_Cvtvec@@XZ") != nullptr);
    }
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
    test_locale();
    test_ctype();
    test_codecvt();
    test_ios_base();
    test_streambuf();
    test_ostream();
    test_istream();
    test_std_streams();
    test_misc();
    test_time_put_codecvt();
    test_time_get();
    test_num_helpers();
    test_filesystem();
    test_crt_wrappers();
    test_time_base();
    test_special_math();
    test_tzdb();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("MSVCP OK\n");
    return 0;
}
extern "C" void __cdecl mainCRTStartup(void) { ExitProcess((unsigned)main()); }
