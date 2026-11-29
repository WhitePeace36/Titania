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

/* shell32 */
static WINAPI HRESULT tt_SHGetPropertyStoreForWindow(HWND h, const GUID *iid, void **out)
{
    (void)h; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL_;
}
/* dcomp: DirectComposition. Swapchains present directly to the HWND (Wayland subsurface), so
 * there is no composition tree; Godot's D3D12 renderer only needs the DLL to load. Chromium takes
 * the failure as "no DirectComposition" and presents with a plain swap chain on the browser's window
 * (from its GPU process: xwindow.cpp), as on Windows 7. */
static WINAPI HRESULT tt_DCompositionCreateDevice(void *dxgi_device, const GUID *iid, void **out)
{
    (void)dxgi_device; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL_;
}

TT_EXPORTS("dcomp", hresult_dcomp, TT_X(DCompositionCreateDevice), { "DCompositionCreateDevice2", (void *)tt_DCompositionCreateDevice },
    { "DCompositionCreateDevice3", (void *)tt_DCompositionCreateDevice })
TT_EXPORTS("shell32", hresult_shell32, TT_X(SHGetPropertyStoreForWindow))
/* structured storage (compound files) is not implemented */
static WINAPI HRESULT tt_CreateILockBytesOnHGlobal(void *hg, BOOL del, void **out) { (void)hg; (void)del; if (out) *out = NULL; return E_NOTIMPL; }
static WINAPI HRESULT tt_GetHGlobalFromILockBytes(void *lb, void **out) { (void)lb; if (out) *out = NULL; return E_NOTIMPL; }
static WINAPI HRESULT tt_StgCreateDocfileOnILockBytes(void *lb, DWORD mode, DWORD r, void **out) { (void)lb; (void)mode; (void)r; if (out) *out = NULL; return E_NOTIMPL; }
TT_EXPORTS("ole32", hresult_ole32, TT_X(CreateILockBytesOnHGlobal), TT_X(GetHGlobalFromILockBytes),
    TT_X(StgCreateDocfileOnILockBytes))
