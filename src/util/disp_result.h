/* A result that a method writes when it returns, not before: the result can be one of its arguments. */
#pragma once
#include "titania.h"
#include "oleauto.h"

namespace tt {

/* DispResult result(res): from here on res is a local, empty VARIANT; it goes to the caller's when the scope ends (null stays null).
 * Check that the caller's can be written first. */
struct DispResult {
    VARIANT v, *out;
    explicit DispResult(VARIANT *&res) : out(res) { tt_VariantInit(&v); if (out) res = &v; }
    ~DispResult() { if (out && !tt_probe_poke_copy(out, &v, sizeof v)) tt_VariantClear(&v); }
    DispResult(const DispResult &) = delete;
    DispResult &operator=(const DispResult &) = delete;
};

}
