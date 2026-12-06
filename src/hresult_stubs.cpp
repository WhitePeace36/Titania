/*
 * Honest failures for COM/HRESULT factory functions that are not implemented yet.
 *
 * The generic unimplemented-import stub (src/loader_builtin.cpp) returns E_NOTIMPL for these too
 * (src/stub_returns.inc) but cannot clear the output pointer (Godot once dereferenced such a
 * "factory"). These clear it as well, so callers take their fallback paths.
 * (DirectWrite is in src/dwrite.cpp; SHGetPropertyStoreForWindow is in src/shell_ext.cpp.)
 */
#include "titania.h"
#include "com.h"

/* structured storage (compound files) is not implemented */
