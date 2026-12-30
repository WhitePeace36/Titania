/* Puts Win32 LastErrorValue back at the end of a scope when the calling thread has a TEB. */
#pragma once
#include "titania.h"

extern "C" WINAPI bool tt_thread_has_teb_ms(void);

namespace tt {
struct KeepLastError {
    bool ok;
    DWORD e;
    KeepLastError() : ok(tt_thread_has_teb_ms()), e(ok ? tt_get_last_error() : 0u) {}
    ~KeepLastError() { if (ok) tt_set_last_error(e); }
    KeepLastError(const KeepLastError &) = delete;
    KeepLastError &operator=(const KeepLastError &) = delete;
};
}
