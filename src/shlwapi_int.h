/*
 * Internal helpers shared by the shlwapi sources (src/shlwapi_*.cpp): calls into other builtin
 * DLLs, character-type-generic string helpers for the A/W pairs, and ANSI <-> UTF-16 conversion.
 * A functions work on ANSI code page bytes: the separators they look for are ASCII, and nx() steps
 * over a DBCS character whole (its trail byte may look like '\\' or a letter); with UTF-8 every
 * multi-byte byte is >= 0x80, so stepping by bytes is safe.
 */
#pragma once
#include "titania.h"
#include "com.h"
#include <string>
#include <type_traits>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace shl {

/* another builtin's export, looked up atomically once per call site */
template <class F> inline F api(const char *dll, const char *name) { return (F)tt_builtin_lookup(dll, name); }
#define SHL_API(dll, name, ret, ...) TT_BUILTIN_FN(dll, name, ret __VA_OPT__(,) __VA_ARGS__)

constexpr size_t MAXP = 260;

static inline WINAPI __attribute__((noinline, cold)) bool acp_lead_slow(unsigned char b) { return tt_acp_lead(b); }
static inline bool acp_lead_fast(unsigned char b) { return b >= 0x80 && tt_acp_table && acp_lead_slow(b); }
static inline WINAPI __attribute__((noinline, cold)) unsigned char acp_upper_slow(unsigned char b) { return tt_acp_upper(b); }
static inline unsigned char acp_upper_fast(unsigned char b) { return b < 0x80 ? (unsigned char)(b >= 'a' && b <= 'z' ? b - 32 : b) : acp_upper_slow(b); }

template <class C> inline size_t slen(const C *s) { size_t n = 0; while (s[n]) n++; return n; }
/* the next character */
template <class C> inline C *nx(C *p) { return p + 1; }
inline const char *nx(const char *p) { return p + (acp_lead_fast((unsigned char)*p) && p[1] ? 2 : 1); }
inline char *nx(char *p) { return p + (acp_lead_fast((unsigned char)*p) && p[1] ? 2 : 1); }
/* the last character of a non-empty string (where a DBCS character starts) */
template <class C> inline C *lastc(C *s, size_t n) { if (sizeof(C) == 2 || !tt_acp_table) return s + n - 1; C *r = s; for (C *p = s; *p; p = nx(p)) r = p; return r; }
template <class C> inline C *schr(const C *s, int c) { for (; *s; s = nx(s)) if (*s == (C)c) return (C *)s; return nullptr; }
template <class C> inline C *srchr(const C *s, int c) { C *r = nullptr; for (; *s; s = nx(s)) if (*s == (C)c) r = (C *)s; return r; }

/* case folding: ASCII for ANSI bytes, Unicode simple upper case for UTF-16 */
static inline WINAPI __attribute__((noinline, cold)) WCHAR upc_slow(WCHAR c) { return SHL_API("ntdll", RtlUpcaseUnicodeChar, WCHAR, WCHAR)(c); }
inline WCHAR upc(WCHAR c) { return c < 0x80 ? (WCHAR)(c >= 'a' && c <= 'z' ? c - 32 : c) : upc_slow(c); }
inline char upc(char c) { return c >= 'a' && c <= 'z' ? (char)(c - 32) : c; }
static inline WINAPI TT_NOSP __attribute__((noinline, cold)) WCHAR lwc_slow(WCHAR c) { WCHAR b[2] = { c, 0 }; SHL_API("user32", CharLowerW, WCHAR *, WCHAR *)(b); return b[0]; }
inline WCHAR lwc(WCHAR c) { return c < 0x80 ? (WCHAR)(c >= 'A' && c <= 'Z' ? c + 32 : c) : lwc_slow(c); }
inline char lwc(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }
/* the character at p and its length: a DBCS character is one, lead | trail << 8 (see StrChrA in shlwapi_str.cpp) */
inline unsigned ch_at(const WCHAR *p, int *n) { *n = 1; return *p; }
inline unsigned ch_at(const char *p, int *n)
{
    unsigned char b = (unsigned char)*p;
    if (acp_lead_fast(b) && p[1]) { *n = 2; return b | (unsigned)(unsigned char)p[1] << 8; }
    *n = 1; return b;
}
/* without case: single-byte characters by the ANSI code page's pairs, double-byte ones compare exactly */
template <class C> inline unsigned fold(unsigned c, bool ci)
{
    if (!ci) return c;
    if constexpr (sizeof(C) == 2) return upc((WCHAR)c);
    else return c < 0x100 ? acp_upper_fast((unsigned char)c) : c;
}
template <class C> inline int sicmp(const C *a, const C *b)
{
    for (;; a++, b++) { C x = upc(*a), y = upc(*b); if (x != y || !x) return (int)(std::make_unsigned_t<C>)x - (int)(std::make_unsigned_t<C>)y; }
}
template <class C> inline int snicmp(const C *a, const C *b, size_t n)
{
    for (; n; n--, a++, b++) { C x = upc(*a), y = upc(*b); if (x != y || !x) return (int)(std::make_unsigned_t<C>)x - (int)(std::make_unsigned_t<C>)y; }
    return 0;
}

typedef std::basic_string<WCHAR> wstr;
/* ANSI (UTF-8) -> UTF-16 and back */
inline wstr to_w(const char *s) { wstr r; if (!s) return r; int n = tt_acp_to_utf16(s, -1, nullptr, 0); if (n > 0) { r.resize((size_t)n); tt_acp_to_utf16(s, -1, &r[0], n); } while (!r.empty() && !r.back()) r.pop_back(); return r; }
inline std::string to_a(const WCHAR *w, int len = -1) { std::string r; if (!w) return r; int n = tt_utf16_to_acp(w, len, nullptr, 0); if (n > 0) { r.resize((size_t)n); tt_utf16_to_acp(w, len, &r[0], n); } while (!r.empty() && !r.back()) r.pop_back(); return r; }
/* copy a string into a caller buffer of cap units, truncated (always terminated when cap > 0) */
template <class C> inline void put(C *dst, const C *src, size_t n, size_t cap)
{
    if (!cap) return;
    if (n >= cap) n = cap - 1;
    for (size_t i = 0; i < n; i++) dst[i] = src[i];
    dst[n] = 0;
}
inline void put_a(char *dst, const WCHAR *w, size_t cap) { std::string a = to_a(w); put(dst, a.c_str(), a.size(), cap); }

} // namespace shl

/* IStream::CopyTo between streams of different classes on the same bytes. Only our own objects are looked into: a program's sees no call */
struct IStream_;
void *tt_ras_inside(void *ras);                       /* windows_storage.cpp: what an InMemoryRandomAccessStream wraps; any other stream itself; no reference */
IStream_ *tt_stream_inside(IStream_ *s);              /* shcore_ext.cpp: the stream with the bytes behind a stream over one of our random access streams (a reference), or null */
bool tt_same_memory(IStream_ *a, IStream_ *b);        /* shlwapi.cpp: both are memory streams, on the same bytes */
