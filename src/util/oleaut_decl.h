/* Direct oleaut32 BSTR / VARIANT entry points (defined in src/oleaut32.cpp). */
#pragma once
#include "titania.h"

struct VARIANT;

extern "C" {
WINAPI WCHAR *tt_SysAllocString(const WCHAR *s);
WINAPI WCHAR *tt_SysAllocStringLen(const WCHAR *s, UINT n);
WINAPI WCHAR *tt_SysAllocStringByteLen(const char *s, UINT bytes);
WINAPI void tt_SysFreeString(WCHAR *s);
WINAPI UINT tt_SysStringLen(WCHAR *s);
WINAPI UINT tt_SysStringByteLen(WCHAR *s);
WINAPI void tt_VariantInit(VARIANT *v);
WINAPI LONG tt_VariantClear(VARIANT *v);
WINAPI LONG tt_VariantCopy(VARIANT *dst, const VARIANT *src);
WINAPI LONG tt_VariantCopyInd(VARIANT *dst, const VARIANT *src);
}
