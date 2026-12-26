/*
 * gameinput.dll: on Windows 10 19H1 and later a part of the OS (system32\GameInput.dll, the v0 API that
 * games such as Le Mans Ultimate import). Microsoft's GameInput redistributable (GameInputRedist.msi in the
 * Microsoft.GameInput NuGet package, entry "gameinput" in src/redist.cpp) does not install that file: it
 * installs GameInputRedist.dll, which implements every API version (GameInputCreate for v0,
 * GameInputInitialize for v1 and later), into C:\Program Files\Microsoft GameInput\x64 and \x86, and
 * newer games link Microsoft's loader stub (GameInput.lib) that finds it there. So gameinput.dll is
 * Titania's and thin: both exports go to the installed GameInputRedist.dll of the process's
 * architecture, loaded once; the device work (HID, XInput, raw input) is Microsoft's, on Titania's
 * hid.dll/setupapi/cfgmgr32 and XInput.
 *
 * The builtin exists only while the redistributable is installed (tt_gameinput_present, asked by the
 * loader's builtin_group): before that gameinput.dll is a missing DLL, which installs it (src/redist.cpp),
 * and a native gameinput.dll (next to a program, in system32) still wins over the builtin.
 */
#include "titania.h"
#include "com.h"
#include "util/code_ptr.h"
#include <atomic>
#include <sys/stat.h>

namespace {
const char *redist_dll() { return TT_64 ? "C:\\Program Files\\Microsoft GameInput\\x64\\GameInputRedist.dll" : "C:\\Program Files\\Microsoft GameInput\\x86\\GameInputRedist.dll"; }
std::atomic<int> present_cache{0};   /* 1: seen installed (the redistributable is not removed under a running program) */
std::atomic<HMODULE> impl{nullptr};

/* the installed GameInputRedist.dll's export `name`, or NULL (err: the Win32 error) */
void *target(const char *name, DWORD *err)
{
    HMODULE m = impl.load(std::memory_order_acquire);
    tt_module *k32 = tt_load_library("kernel32.dll", NULL);
    if (!m) {
        typedef HMODULE (WINAPI *ll_t)(const char *, HANDLE, DWORD);
        ll_t ll = (ll_t)tt_get_proc_address(k32, "LoadLibraryExA", 0);
        m = ll ? ll(redist_dll(), NULL, 8 /* LOAD_WITH_ALTERED_SEARCH_PATH: its DLLs from its directory */) : NULL;
        if (!m) {
            typedef DWORD (WINAPI *gle_t)(void);
            gle_t gle = (gle_t)tt_get_proc_address(k32, "GetLastError", 0);
            *err = gle ? gle() : 126;
            if (!*err) *err = 126;   /* ERROR_MOD_NOT_FOUND */
            tt_log("gameinput: %s cannot be loaded (error %lu): the GameInput redistributable is not installed in this prefix (titania --install-redist gameinput)\n",
                   redist_dll(), (unsigned long)*err);
            return nullptr;
        }
        HMODULE prev = nullptr;
        if (!impl.compare_exchange_strong(prev, m)) m = prev;   /* another thread loaded it first: the same module */
    }
    typedef void *(WINAPI *gpa_t)(HMODULE, const char *);
    gpa_t gpa = (gpa_t)tt_get_proc_address(k32, "GetProcAddress", 0);
    void *f = gpa ? gpa(m, name) : nullptr;
    if (!f) *err = 127;   /* ERROR_PROC_NOT_FOUND */
    return f;
}
} // namespace

/* the redistributable is installed in the prefix: this architecture's GameInputRedist.dll is there */
bool tt_gameinput_present(void)
{
    if (present_cache.load(std::memory_order_acquire)) return true;
    if (!tt_prefix || !*tt_prefix) return false;
    char *u = tt_win_to_unix(redist_dll());
    struct stat st;
    bool ok = u && !stat(u, &st) && S_ISREG(st.st_mode);
    free(u);
    if (ok) present_cache.store(1, std::memory_order_release);
    return ok;
}

static inline HRESULT hr_win32(DWORD e) { return (HRESULT)(0x80070000u | (e & 0xFFFF)); }

/* the v0 entry point (Windows' inbox GameInput.dll); out is the redistributable's to check */
static WINAPI HRESULT tt_GameInputCreate(void **out)
{
    DWORD err = 0;
    auto f = (HRESULT (WINAPI *)(void **))target("GameInputCreate", &err);
    if (!f) {
        if (out) {
            if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
        }
        return hr_win32(err);
    }
    if (!tt_code_callable((const void *)f)) {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_FAIL;
    }
    tt::AppCall ac;
    return f(out);
}

/* v1 and later: the interface version by its IID */
static WINAPI HRESULT tt_GameInputInitialize(const GUID *iid, void **out)
{
    DWORD err = 0;
    auto f = (HRESULT (WINAPI *)(const GUID *, void **))target("GameInputInitialize", &err);
    if (!f) {
        if (out) {
            if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
        }
        return hr_win32(err);
    }
    if (!tt_code_callable((const void *)f)) {
        if (out && tt_mem_writable(out, sizeof(*out))) *out = nullptr;
        return E_FAIL;
    }
    tt::AppCall ac;
    return f(iid, out);
}

TT_EXPORTS("gameinput", gameinput, TT_X(GameInputCreate), TT_X(GameInputInitialize))
