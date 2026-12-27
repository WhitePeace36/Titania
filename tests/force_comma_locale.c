/*
 * Host LD_PRELOAD helper for tests/test_h21_s4_p2_locale_1440.c:
 * switches host glibc LC_NUMERIC to a comma-decimal locale if installed,
 * verifying that Titania's COM/XML/CSS/WMI/OLEAUT/JSProxy parsers & formatters
 * remain completely independent of host LC_NUMERIC.
 */
#include <locale.h>

__attribute__((constructor))
static void tt_force_comma_locale_init(void)
{
    if (!setlocale(LC_NUMERIC, "de_AT.utf8"))
        if (!setlocale(LC_NUMERIC, "de_DE.UTF-8"))
            if (!setlocale(LC_NUMERIC, "de_DE.utf8"))
                setlocale(LC_NUMERIC, "fr_FR.UTF-8");
}
