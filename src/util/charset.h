#pragma once
/*
 * Web charset labels and their text (implemented in src/mlang.cpp).
 */
#include "titania.h"
#include <string>

/* a label's code page ("GB2312", any case: 936); 0: unknown */
UINT tt_mlang_charset_cp(const std::string &label);
/* bytes in a code page, 1200 and 1201 (UTF-16) too, as UTF-16; false: not a code page that can be read */
bool tt_mlang_decode(UINT cp, const char *src, size_t n, std::u16string &out);
