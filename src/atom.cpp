/*
 * Atom tables (kernel32): AddAtom/FindAtom/DeleteAtom/GetAtomName and the Global* variants.
 *
 * Integer atoms (MAKEINTATOM(n) or the string "#n") below 0xC000 are their own value; string
 * atoms are 0xC000 and up, matched case-insensitively, reference counted (DeleteAtom returns 0
 * once released, the atom itself while references remain). The local and global tables are
 * separate, as on Windows; the global one is per process here (Delphi's VCL and many other
 * programs use it only within the process).
 */
#include "titania.h"
#include <wctype.h>
#include <string>
#include <unordered_map>
#include <vector>

typedef WORD ATOM_;
#define ERROR_INVALID_HANDLE_ 6
#define ERROR_FILE_NOT_FOUND_ 2
#define ERROR_INSUFFICIENT_BUFFER_ 122

namespace {
struct atom_table {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<std::u16string, ATOM_> by_name;          /* lowercase name -> atom */
    std::vector<std::pair<std::u16string, int>> slots;          /* atom - 0xC000 -> (name as given, refs) */
};
}
static atom_table local_atoms, global_atoms;

static std::u16string lower(const std::u16string &s)
{
    std::u16string r = s;
    for (auto &c : r) c = (char16_t)towlower((wint_t)c);
    return r;
}
/* an integer atom: MAKEINTATOM or "#123" */
static bool int_atom(const WCHAR *name, ATOM_ *out)
{
    if ((uintptr_t)name < 0x10000) { *out = (ATOM_)(uintptr_t)name; return true; }
    if (name[0] != '#') return false;
    unsigned v = 0; const WCHAR *p = name + 1;
    if (!*p) return false;
    for (; *p; p++) { if (*p < '0' || *p > '9') return false; v = v * 10 + (*p - '0'); if (v > 0xFFFF) return false; }
    *out = (ATOM_)v;
    return true;
}

static ATOM_ add(atom_table &t, const WCHAR *name)
{
    ATOM_ a;
    if (int_atom(name, &a)) {
        if (!a || a >= 0xC000) { tt_set_last_error(87 /* ERROR_INVALID_PARAMETER */); return 0; }
        return a;
    }
    std::u16string n((const char16_t *)name), k = lower(n);
    if (n.empty() || n.size() > 255) { tt_set_last_error(87); return 0; }
    tt::ScopedLock l(t.lock);
    auto it = t.by_name.find(k);
    if (it != t.by_name.end()) { t.slots[it->second - 0xC000].second++; return it->second; }
    size_t i = 0;
    while (i < t.slots.size() && t.slots[i].second > 0) i++;   /* reuse a free slot */
    if (i >= 0x4000) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
    if (i == t.slots.size()) t.slots.emplace_back();
    t.slots[i] = { n, 1 };
    a = (ATOM_)(0xC000 + i);
    t.by_name[k] = a;
    return a;
}
static ATOM_ find(atom_table &t, const WCHAR *name)
{
    ATOM_ a;
    if (int_atom(name, &a)) return a && a < 0xC000 ? a : 0;
    tt::ScopedLock l(t.lock);
    auto it = t.by_name.find(lower((const char16_t *)name));
    if (it == t.by_name.end()) { tt_set_last_error(ERROR_FILE_NOT_FOUND_); return 0; }
    return it->second;
}
static ATOM_ del(atom_table &t, ATOM_ a)
{
    if (a < 0xC000) return 0;   /* integer atoms: nothing to release */
    tt::ScopedLock l(t.lock);
    size_t i = a - 0xC000;
    if (i >= t.slots.size() || t.slots[i].second <= 0) { tt_set_last_error(ERROR_INVALID_HANDLE_); return a; }
    if (--t.slots[i].second == 0) t.by_name.erase(lower(t.slots[i].first));
    return 0;
}
static UINT name_of(atom_table &t, ATOM_ a, WCHAR *buf, int n)
{
    if (!buf || n <= 0) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    std::u16string s;
    if (a && a < 0xC000) s = (const char16_t *)tt::U16(("#" + std::to_string(a)).c_str()).c_str();
    else {
        tt::ScopedLock l(t.lock);
        size_t i = a - 0xC000;
        if (a < 0xC000 || i >= t.slots.size() || t.slots[i].second <= 0) { tt_set_last_error(ERROR_INVALID_HANDLE_); return 0; }
        s = t.slots[i].first;
    }
    size_t k = s.size() < (size_t)n - 1 ? s.size() : (size_t)n - 1;
    memcpy(buf, s.data(), k * 2); buf[k] = 0;
    if (k < s.size()) tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
    return (UINT)k;
}
static WCHAR *wide(const char *s) { return (uintptr_t)s < 0x10000 ? (WCHAR *)s : tt_u2w(s, -1); }
static void unwide(const char *s, WCHAR *w) { if ((uintptr_t)s >= 0x10000) free(w); }
static UINT name_of_a(atom_table &t, ATOM_ a, char *buf, int n)
{
    WCHAR w[257]; UINT k = name_of(t, a, w, 257);
    if (!k) { if (buf && n > 0) buf[0] = 0; return 0; }
    char *u = tt_w2u(w, -1); size_t l = strlen(u);
    if (!buf || n <= 0) { free(u); tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    size_t c = l < (size_t)n - 1 ? l : (size_t)n - 1;
    memcpy(buf, u, c); buf[c] = 0; free(u);
    return (UINT)c;
}

static WINAPI ATOM_ tt_AddAtomW(const WCHAR *n) { return add(local_atoms, n); }
static WINAPI ATOM_ tt_AddAtomA(const char *n) { WCHAR *w = wide(n); ATOM_ a = add(local_atoms, w); unwide(n, w); return a; }
static WINAPI ATOM_ tt_FindAtomW(const WCHAR *n) { return find(local_atoms, n); }
static WINAPI ATOM_ tt_FindAtomA(const char *n) { WCHAR *w = wide(n); ATOM_ a = find(local_atoms, w); unwide(n, w); return a; }
static WINAPI ATOM_ tt_DeleteAtom(ATOM_ a) { return del(local_atoms, a); }
static WINAPI UINT tt_GetAtomNameW(ATOM_ a, WCHAR *b, int n) { return name_of(local_atoms, a, b, n); }
static WINAPI UINT tt_GetAtomNameA(ATOM_ a, char *b, int n) { return name_of_a(local_atoms, a, b, n); }
static WINAPI ATOM_ tt_GlobalAddAtomW(const WCHAR *n) { return add(global_atoms, n); }
static WINAPI ATOM_ tt_GlobalAddAtomA(const char *n) { WCHAR *w = wide(n); ATOM_ a = add(global_atoms, w); unwide(n, w); return a; }
static WINAPI ATOM_ tt_GlobalAddAtomExW(const WCHAR *n, DWORD f) { (void)f; return add(global_atoms, n); }
static WINAPI ATOM_ tt_GlobalAddAtomExA(const char *n, DWORD f) { (void)f; return tt_GlobalAddAtomA(n); }
static WINAPI ATOM_ tt_GlobalFindAtomW(const WCHAR *n) { return find(global_atoms, n); }
static WINAPI ATOM_ tt_GlobalFindAtomA(const char *n) { WCHAR *w = wide(n); ATOM_ a = find(global_atoms, w); unwide(n, w); return a; }
static WINAPI ATOM_ tt_GlobalDeleteAtom(ATOM_ a) { return del(global_atoms, a); }
static WINAPI UINT tt_GlobalGetAtomNameW(ATOM_ a, WCHAR *b, int n) { return name_of(global_atoms, a, b, n); }
static WINAPI UINT tt_GlobalGetAtomNameA(ATOM_ a, char *b, int n) { return name_of_a(global_atoms, a, b, n); }
static WINAPI BOOL tt_InitAtomTable(DWORD n) { (void)n; return TRUE; }

TT_EXPORTS("kernel32", atom,
    TT_X(AddAtomW), TT_X(AddAtomA), TT_X(FindAtomW), TT_X(FindAtomA), TT_X(DeleteAtom), TT_X(GetAtomNameW), TT_X(GetAtomNameA),
    TT_X(GlobalAddAtomW), TT_X(GlobalAddAtomA), TT_X(GlobalAddAtomExW), TT_X(GlobalAddAtomExA), TT_X(GlobalFindAtomW),
    TT_X(GlobalFindAtomA), TT_X(GlobalDeleteAtom), TT_X(GlobalGetAtomNameW), TT_X(GlobalGetAtomNameA), TT_X(InitAtomTable))
