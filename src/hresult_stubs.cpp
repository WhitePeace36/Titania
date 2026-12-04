/*
 * Honest failures for COM/HRESULT factory functions that are not implemented yet.
 *
 * The generic unimplemented-import stub (src/loader_builtin.cpp) returns E_NOTIMPL for these too
 * (src/stub_returns.inc) but cannot clear the output pointer (Godot once dereferenced such a
 * "factory"). These clear it as well, so callers take their fallback paths. (DirectWrite has its own implementation now: src/dwrite.cpp.)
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
TT_EXPORTS("shell32", hresult_shell32, TT_X(SHGetPropertyStoreForWindow))
/* structured storage (compound files) is not implemented */
