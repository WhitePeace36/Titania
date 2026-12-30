/* H44-PRF-04: run a COM object's last-Release() teardown in a cold WINAPI helper, so the hot ms_abi
 * Release() never calls SysV code (operator delete, destructors, unregistration) and needs no BB0
 * XMM6-15 spills on the common non-zero decrement. The statements run in a [this] lambda passed by
 * value (one register, no address-taken local, so no stack protector either); they see the object's
 * members as written, must not `return`, and may not use the caller's locals. */
#pragma once
#include "titania.h"

template <class F> [[gnu::noinline, gnu::cold]] static void WINAPI tt_com_cold_run(F f) { f(); }
#define TT_COM_COLD(...) tt_com_cold_run([this]() { __VA_ARGS__; })
#define TT_COM_DELETE_THIS() TT_COM_COLD(delete this)
