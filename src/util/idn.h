#pragma once
#include "titania.h"
#include <unicode/uidna.h>
#include <string>

extern UIDNA *tt_uidna_cached(bool std3);   /* normaliz.cpp: immutable, thread-safe ICU UTS #46 singleton */

/* Shared UTS #46 IDN-to-ASCII conversion (safe on both Windows threads and TEB-less native threads). */
static inline bool tt_idn_to_ascii_w(const WCHAR *in, WCHAR *out, int cap)
{
    if (!in || !out || cap <= 1) return false;
    if (tt_thread_has_teb()) {
        auto idn = TT_BUILTIN_FN("normaliz", IdnToAscii, int, DWORD, const WCHAR *, int, WCHAR *, int);
        if (idn) return idn(0, in, -1, out, cap) > 0;
    }
    UIDNA *uh = tt_uidna_cached(false);
    if (!uh) return false;
    UErrorCode ue = U_ZERO_ERROR;
    UIDNAInfo uinfo = UIDNA_INFO_INITIALIZER;
    int32_t n = uidna_nameToASCII(uh, (const UChar *)in, -1, (UChar *)out, cap - 1, &uinfo, &ue);
    uint32_t errs = uinfo.errors & ~(UIDNA_ERROR_LEADING_HYPHEN | UIDNA_ERROR_TRAILING_HYPHEN | UIDNA_ERROR_HYPHEN_3_4);
    if (U_FAILURE(ue) || errs || n <= 0 || n >= cap) return false;
    out[n] = 0;
    return true;
}

static inline bool tt_idn_to_ascii_u8(const std::string &in, std::string &out)
{
    bool non_ascii = false;
    for (unsigned char ch : in) if (ch >= 0x80) { non_ascii = true; break; }
    if (!non_ascii) { out = in; return true; }
    tt::U16 w(in.c_str());
    WCHAR buf[512];
    if (!w.c_str() || !tt_idn_to_ascii_w(w.c_str(), buf, 512)) return false;
    out.clear();
    for (int i = 0; i < 512 && buf[i]; i++) out.push_back((char)buf[i]);
    return !out.empty();
}
