/*
 * Windows Runtime support for builtin runtime classes (src/winrt.cpp): IInspectable, HSTRING helpers
 * and the class registry behind RoGetActivationFactory/RoActivateInstance.
 *
 * A runtime class registers with TT_WINRT_CLASS(tag, u"Namespace.Class", factory); the factory
 * returns the class's activation factory (IActivationFactory plus its statics interfaces) for an IID.
 */
#pragma once
#include "com.h"

typedef struct HSTRING__ *HSTRING;
struct EventRegistrationToken { int64_t value; };

TT_GUID(IID_IInspectable, 0xAF86E2E0, 0xB12D, 0x4C6A, 0x9C, 0x5A, 0xD7, 0xAA, 0x65, 0x10, 0x1E, 0x90);
TT_GUID(IID_IActivationFactory, 0x00000035, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IAgileObject, 0x94EA2B94, 0xE9CC, 0x49E0, 0xC0, 0xFF, 0xEE, 0x64, 0xCA, 0x8F, 0x5B, 0x90);
#define E_BOUNDS ((HRESULT)0x8000000B)

/* Win11 26100 (WRL ActivationFactory): GetRuntimeClassName on an activation factory fails with E_ILLEGAL_METHOD_CALL. */
inline HRESULT tt_winrt_factory_class_name(HSTRING *name)
{
    if (!name || !tt_mem_writable(name, sizeof *name)) return E_POINTER;
    *name = nullptr;
    return (HRESULT)0x8000000E; /* E_ILLEGAL_METHOD_CALL */
}

namespace tt {
struct IInspectable : IUnknown {
    virtual HRESULT WINAPI GetIids(ULONG *count, GUID **iids) = 0;
    virtual HRESULT WINAPI GetRuntimeClassName(HSTRING *name) = 0;
    virtual HRESULT WINAPI GetTrustLevel(int *level) = 0;
};
struct IActivationFactory : IInspectable {
    virtual HRESULT WINAPI ActivateInstance(IInspectable **out) = 0;
};
} // namespace tt

/* HSTRINGs through combase's own functions (any thread with a TEB) */
HRESULT WINAPI tt_hstring_create(const char16_t *s, HSTRING *out);
const WCHAR *WINAPI tt_hstring_buffer(HSTRING h, uint32_t *len);
void WINAPI tt_hstring_delete(HSTRING h);
/* GetIids' CoTaskMemAlloc'd list. Pointer + count (one IID by value): an initializer_list by value, or a one-element backing
 * array, is an address-taken stack object (stack canary -> SysV __stack_chk_fail -> XMM6-15 spills in every GetIids); a
 * longer constant list's array lives in .rodata. */
HRESULT WINAPI tt_winrt_iids_n(ULONG *count, GUID **out, const GUID *const *iids, size_t n);
HRESULT WINAPI tt_winrt_iid1(ULONG *count, GUID **out, const GUID *iid);
__attribute__((always_inline)) inline HRESULT tt_winrt_iids(ULONG *count, GUID **out, std::initializer_list<const GUID *> iids)
{ return iids.size() == 1 ? tt_winrt_iid1(count, out, *iids.begin()) : tt_winrt_iids_n(count, out, iids.begin(), iids.size()); }

typedef HRESULT (*tt_winrt_factory)(const GUID &iid, void **out);
struct tt_winrt_class { const char16_t *name; tt_winrt_factory get; tt_winrt_class *next; };
void tt_winrt_register(tt_winrt_class *c);
HRESULT tt_winrt_get_class_factory(const char16_t *name, const GUID &iid, void **out);
/* WinRT delegate STA affinity & marshaling (src/winrt.cpp):
 * - tt_winrt_delegate_apt: 0 for MTA/non-COM or IAgileObject delegates, else registering STA id (prepares STA window).
 * - tt_winrt_release_on_apt: releases delegate on its STA if apt > 0 and on another thread, else immediately.
 * - tt_winrt_invoke_event / tt_winrt_invoke_async: fast-path direct Invoke when agile/MTA/same STA; otherwise retains
 *   box + AddRefs sender/args and dispatches asynchronously onto STA apt via orpc::apartment_run_async. */
int32_t tt_winrt_delegate_apt(tt::IUnknown *handler);
void WINAPI tt_winrt_release_on_apt(int32_t apt, tt::IUnknown *handler);
void tt_winrt_invoke_event(int32_t apt, tt::IUnknown *handler,
                           void *box, void (*box_retain)(void *), void (*box_release)(void *),
                           tt::IUnknown *sender, tt::IUnknown *args);
void tt_winrt_invoke_async(int32_t apt, tt::IUnknown *handler,
                           void *box, void (*box_retain)(void *), void (*box_release)(void *),
                           tt::IUnknown *async_info, int32_t status);
#define TT_WINRT_CLASS(tag, name, factory)                                                \
    static tt_winrt_class tt_wrc_##tag = { name, factory, nullptr };                     \
    __attribute__((constructor)) static void tt_wrcreg_##tag(void) { tt_winrt_register(&tt_wrc_##tag); }
