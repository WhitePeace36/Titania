/* Can code run at an address the program gave (a callback, a handler)? */
#pragma once
#include "titania.h"

bool tt_vm_code_executable(const void *p);   /* kernel32_vm.cpp */

static inline bool tt_code_executable(const void *p)
{
    return tt_vm_code_executable(p);
}

/* Guest, Titania builtin, or loaded host DSO (e.g. dlopen'd libvkd3d-utils) executable code check. */
WINAPI bool tt_code_callable(const void *p);   /* loader.cpp */
