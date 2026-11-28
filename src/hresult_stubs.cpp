/*
 * Honest failures for COM/HRESULT factory functions that are not implemented yet.
 *
 * The generic unimplemented-import stub (src/loader.cpp) returns 0, which for these functions
 * means S_OK with an unwritten output pointer (Godot once dereferenced such a "factory" and
 * crashed). These return E_NOTIMPL and clear the output instead, so callers take their fallback
 * paths. (DirectWrite has its own implementation now: src/dwrite.cpp.)
 */
#include "titania.h"
#include "com.h"

static constexpr HRESULT E_NOTIMPL_ = (HRESULT)0x80004001;

/* combase / WinRT: no Windows Runtime classes (RoGetActivationFactory(HSTRING, riid, out)) */
static WINAPI HRESULT tt_RoGetActivationFactory(void *cls, const GUID *iid, void **out)
{
    (void)cls; (void)iid;
    if (out) *out = NULL;
    return (HRESULT)0x80040154;                      /* REGDB_E_CLASSNOTREG, as for an unknown class */
}
static WINAPI BOOL tt_RoOriginateLanguageException(HRESULT hr, void *msg, void *err) { (void)hr; (void)msg; (void)err; return FALSE; }
/* shell32 */
static WINAPI HRESULT tt_SHCreateItemFromParsingName(const WCHAR *path, void *bc, const GUID *iid, void **out)
{
    (void)path; (void)bc; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL_;
}
static WINAPI HRESULT tt_SHGetPropertyStoreForWindow(HWND h, const GUID *iid, void **out)
{
    (void)h; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL_;
}
static WINAPI HRESULT tt_SetCurrentProcessExplicitAppUserModelID(const WCHAR *id) { (void)id; return S_OK; }
/* ole32 */
static WINAPI HRESULT tt_CoCreateFreeThreadedMarshaler(void *outer, void **out)
{
    (void)outer;
    if (out) *out = NULL;
    return E_NOTIMPL_;
}

/* dcomp: DirectComposition. Swapchains present directly to the HWND (Wayland subsurface), so
 * there is no composition tree; Godot's D3D12 renderer only needs the DLL to load. */
static WINAPI HRESULT tt_DCompositionCreateDevice(void *dxgi_device, const GUID *iid, void **out)
{
    (void)dxgi_device; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL_;
}

/* dinput8: no DirectInput yet (keyboard and mouse come through window messages and raw input,
 * gamepads through XInput); DIERR_UNSUPPORTED-style failure so programs fall back */
static WINAPI HRESULT tt_DirectInput8Create(HINSTANCE inst, DWORD version, const GUID *iid, void **out, void *outer)
{
    (void)inst; (void)version; (void)iid; (void)outer;
    if (out) *out = NULL;
    return E_NOTIMPL_;
}
TT_EXPORTS("dinput8", hresult_dinput8, TT_X(DirectInput8Create))
TT_EXPORTS("dcomp", hresult_dcomp, TT_X(DCompositionCreateDevice), { "DCompositionCreateDevice2", (void *)tt_DCompositionCreateDevice },
    { "DCompositionCreateDevice3", (void *)tt_DCompositionCreateDevice })
TT_EXPORTS("kernel32", hresult_winrt, TT_X(RoGetActivationFactory), TT_X(RoOriginateLanguageException))
TT_EXPORTS("shell32", hresult_shell32, TT_X(SHCreateItemFromParsingName), TT_X(SHGetPropertyStoreForWindow),
    TT_X(SetCurrentProcessExplicitAppUserModelID))
/* structured storage (compound files) is not implemented */
static WINAPI HRESULT tt_CreateILockBytesOnHGlobal(void *hg, BOOL del, void **out) { (void)hg; (void)del; if (out) *out = NULL; return E_NOTIMPL; }
static WINAPI HRESULT tt_GetHGlobalFromILockBytes(void *lb, void **out) { (void)lb; if (out) *out = NULL; return E_NOTIMPL; }
static WINAPI HRESULT tt_StgCreateDocfileOnILockBytes(void *lb, DWORD mode, DWORD r, void **out) { (void)lb; (void)mode; (void)r; if (out) *out = NULL; return E_NOTIMPL; }
TT_EXPORTS("ole32", hresult_ole32, TT_X(CoCreateFreeThreadedMarshaler), TT_X(CreateILockBytesOnHGlobal), TT_X(GetHGlobalFromILockBytes),
    TT_X(StgCreateDocfileOnILockBytes))
