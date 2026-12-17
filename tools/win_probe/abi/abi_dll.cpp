/*
 * abi_dll.cpp - companion DLL for abi_oracle.cpp (cl /LD /O2 /EHsc /MD /std:c++20 /GS).
 *
 * Cross-module C++ EH in both directions, atexit/_onexit/static-dtor teardown order against
 * DllMain(DLL_PROCESS_DETACH), thread_local dtor order against DLL_THREAD_DETACH and a
 * magic-static (_Init_thread_header) race. Events go to one ordered trace shared with the exe;
 * after abi_dll_atexit_record() every event is also written straight to stdout (WriteFile only,
 * so it still works while the process tears down).
 */
#define ABI_DLL_BUILD
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdlib.h>
#include <stdexcept>
#include "abi_shared.h"

static char g_trace[256];
static volatile LONG g_tn;
static volatile LONG g_echo;

void abi_dll_trace_add(char c)
{
    LONG i = InterlockedIncrement(&g_tn) - 1;
    if (i < (LONG)sizeof g_trace - 1)
        g_trace[i] = c;
    if (g_echo) {
        DWORD n;
        WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), &c, 1, &n, nullptr);
    }
}

void abi_dll_trace_reset(void)
{
    ZeroMemory(g_trace, sizeof g_trace);
    g_tn = 0;
}

const char *abi_dll_trace(void) { return g_trace; }

void abi_dll_throw_int(int v) { throw v; }
void abi_dll_throw_obj(int code) { throw AbiErr(code); }
void abi_dll_throw_std(const char *msg) { throw std::runtime_error(msg); }

int abi_dll_catch_obj(void (*fn)(void))
{
    try {
        fn();
    } catch (const AbiBase &e) {
        return e.code;
    }
    return -1;
}

int abi_dll_rethrow_callback(void (*fn)(void))
{
    try {
        fn();
    } catch (...) {
        abi_dll_trace_add('R');
        throw;
    }
    return 0;
}

static void dll_atexit_x(void) { abi_dll_trace_add('x'); }
static int dll_onexit_y(void) { abi_dll_trace_add('y'); return 0; }
struct DllStatic {
    ~DllStatic() { abi_dll_trace_add('z'); }
};

void abi_dll_atexit_record(void)
{
    g_echo = 1;
    atexit(dll_atexit_x);
    _onexit(dll_onexit_y);
    static DllStatic s;
    (void)s;
}

static thread_local int tl_mark;
struct DllTls {
    int v = 0;
    DllTls() { abi_dll_trace_add('c'); }
    ~DllTls() { abi_dll_trace_add('t'); }
};
static thread_local DllTls tl_obj;

void abi_dll_tls_touch(void)
{
    tl_mark = 1;
    tl_obj.v++;
}

static volatile LONG g_magic_ctor;
static int magic_init(int delay_ms)
{
    Sleep(delay_ms);
    return InterlockedIncrement(&g_magic_ctor);
}

int abi_dll_magic_static(int delay_ms)
{
    static const int v = magic_init(delay_ms);
    return v;
}

BOOL WINAPI DllMain(HINSTANCE, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_THREAD_DETACH && tl_mark)
        abi_dll_trace_add('T');
    if (reason == DLL_PROCESS_DETACH)
        abi_dll_trace_add(reserved ? 'P' : 'D');
    return TRUE;
}
