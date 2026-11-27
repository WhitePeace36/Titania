/*
 * Honest failures for COM/HRESULT factory functions that are not implemented yet.
 *
 * The generic unimplemented-import stub (src/loader.cpp) returns 0, which for these functions
 * means S_OK with an unwritten output pointer: Godot dereferenced the "factory" it got from
 * DWriteCreateFactory and crashed. These return E_NOTIMPL and clear the output instead, so
 * callers take their fallback paths (Godot then uses its built-in fonts, no WinRT, ...).
 */
#include "titania.h"
#include "com.h"

static constexpr HRESULT E_NOTIMPL_ = (HRESULT)0x80004001;

/* dwrite: DWriteCreateFactory(type, riid, IUnknown **factory) */
static WINAPI HRESULT tt_DWriteCreateFactory(int type, const GUID *iid, void **out)
{
    (void)type; (void)iid;
    if (out) *out = NULL;
    return E_NOTIMPL_;
}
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

TT_EXPORTS("dwrite", hresult_dwrite, TT_X(DWriteCreateFactory))
TT_EXPORTS("dcomp", hresult_dcomp, TT_X(DCompositionCreateDevice), { "DCompositionCreateDevice2", (void *)tt_DCompositionCreateDevice },
    { "DCompositionCreateDevice3", (void *)tt_DCompositionCreateDevice })
TT_EXPORTS("kernel32", hresult_winrt, TT_X(RoGetActivationFactory), TT_X(RoOriginateLanguageException))
TT_EXPORTS("shell32", hresult_shell32, TT_X(SHCreateItemFromParsingName), TT_X(SHGetPropertyStoreForWindow),
    TT_X(SetCurrentProcessExplicitAppUserModelID))
TT_EXPORTS("ole32", hresult_ole32, TT_X(CoCreateFreeThreadedMarshaler))
