/*
 * ksuser: user-mode kernel streaming (ks.h). KsCreatePin, KsCreateAllocator, KsCreateClock and
 * KsCreateTopologyNode open a pin, allocator, clock or topology node below an open KS object: Windows
 * sends an IRP_MJ_CREATE named "<object type GUID>\<create parameters>" relative to the parent
 * handle, so the result is the parent's driver's answer; the functions return a Win32 error code
 * (the *2 variants of Vista on: the same as an HRESULT).
 *
 * Titania has no kernel-streaming devices (audio is WASAPI on PipeWire), so no handle a program holds
 * is a KS filter, pin or node: a handle that is no open file fails as on Windows
 * (STATUS_INVALID_HANDLE / STATUS_OBJECT_TYPE_MISMATCH: ERROR_INVALID_HANDLE). A disk file or
 * directory hands the create to the file system, which resolves "{GUID}\..." below it as a path whose
 * first component does not exist: ERROR_PATH_NOT_FOUND (STATUS_OBJECT_PATH_NOT_FOUND; derived from
 * the open semantics, not observed on Windows). A pipe, console or other device that does not stream
 * fails with ERROR_INVALID_FUNCTION (STATUS_INVALID_DEVICE_REQUEST). The output handle is left untouched.
 */
#include "titania.h"
#include "com.h"

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

namespace {

constexpr DWORD ERR_INVALID_FUNCTION = 1, ERR_PATH_NOT_FOUND = 3, FT_DISK = 1;

DWORD ks_create(HANDLE parent, const void *params, HANDLE *out)
{
    /* Windows KsiCreateObjectType reads create parameters directly without a NULL check -> AV */
    if (!params || !tt_mem_readable(params, 1)) {
        ULONG_PTR info[2] = { 0, (ULONG_PTR)params };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return ERROR_INVALID_PARAMETER;
    }
    if (!out) return ERROR_INVALID_PARAMETER;
    static void *s_get_type = nullptr;
    auto get_type = (DWORD (WINAPI *)(HANDLE))tt_cached_builtin(&s_get_type, "kernel32", "GetFileType");
    if (!parent || parent == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    DWORD saved = tt_get_last_error();
    tt_set_last_error(0);
    DWORD type = get_type(parent);
    bool bad = !type && tt_get_last_error();   /* FILE_TYPE_UNKNOWN with an error: no open file */
    tt_set_last_error(saved);   /* the functions report through their return value */
    return bad ? ERROR_INVALID_HANDLE : type == FT_DISK ? ERR_PATH_NOT_FOUND : ERR_INVALID_FUNCTION;
}
HRESULT hr_of(DWORD e) { return e ? (HRESULT)(0x80070000u | e) : 0; }

}   // namespace

static WINAPI DWORD tt_KsCreatePin(HANDLE filter, void *connect, DWORD access, HANDLE *out) { return ks_create(filter, connect, out); }
static WINAPI DWORD tt_KsCreateAllocator(HANDLE pin, void *framing, HANDLE *out) { return ks_create(pin, framing, out); }
static WINAPI DWORD tt_KsCreateClock(HANDLE pin, void *create, HANDLE *out) { return ks_create(pin, create, out); }
static WINAPI DWORD tt_KsCreateTopologyNode(HANDLE parent, void *create, DWORD access, HANDLE *out) { return ks_create(parent, create, out); }
static WINAPI HRESULT tt_KsCreatePin2(HANDLE filter, void *connect, DWORD access, HANDLE *out) { return hr_of(ks_create(filter, connect, out)); }
static WINAPI HRESULT tt_KsCreateAllocator2(HANDLE pin, void *framing, HANDLE *out) { return hr_of(ks_create(pin, framing, out)); }
static WINAPI HRESULT tt_KsCreateClock2(HANDLE pin, void *create, HANDLE *out) { return hr_of(ks_create(pin, create, out)); }
static WINAPI HRESULT tt_KsCreateTopologyNode2(HANDLE parent, void *create, DWORD access, HANDLE *out) { return hr_of(ks_create(parent, create, out)); }

TT_EXPORTS("ksuser", ksuser,
    TT_X(KsCreatePin), TT_X(KsCreateAllocator), TT_X(KsCreateClock), TT_X(KsCreateTopologyNode),
    TT_X(KsCreatePin2), TT_X(KsCreateAllocator2), TT_X(KsCreateClock2), TT_X(KsCreateTopologyNode2))
