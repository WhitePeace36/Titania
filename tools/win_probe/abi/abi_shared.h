/* abi_shared.h - types and abi_dll exports shared by abi_oracle.cpp and abi_dll.cpp. */
#pragma once

#ifdef ABI_DLL_BUILD
#define ABI_API __declspec(dllexport)
#else
#define ABI_API __declspec(dllimport)
#endif

/* Defined identically in both modules: MSVC matches cross-module catches by type name. */
struct AbiBase {
    int code;
    explicit AbiBase(int c) : code(c) {}
    virtual ~AbiBase() = default;
    virtual const char *what() const { return "base"; }
};
struct AbiErr : AbiBase {
    using AbiBase::AbiBase;
    const char *what() const override { return "err"; }
};

/* C++ linkage on purpose: /EHsc lets the compiler assume extern "C" functions never throw. */
ABI_API void abi_dll_throw_int(int v);
ABI_API void abi_dll_throw_obj(int code);
ABI_API void abi_dll_throw_std(const char *msg);
ABI_API int abi_dll_catch_obj(void (*fn)(void));        /* DLL catches an exe throw by base */
ABI_API int abi_dll_rethrow_callback(void (*fn)(void)); /* DLL catch(...) + throw; back to exe */
ABI_API void abi_dll_atexit_record(void);               /* DLL atexit/_onexit/static dtor */
ABI_API void abi_dll_tls_touch(void);                   /* DLL thread_local ctor/dtor */
ABI_API int abi_dll_magic_static(int delay_ms);         /* returns the ctor ordinal (1 = once) */
ABI_API void abi_dll_trace_add(char c);
ABI_API void abi_dll_trace_reset(void);
ABI_API const char *abi_dll_trace(void);
