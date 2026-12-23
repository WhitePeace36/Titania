#pragma once
/* Registry values that only mean something together (a provider's DLL and function, in one key or several): when one
 * cannot be written, undo() puts the old values back and removes the keys that were made for them. */
#include "titania.h"
#include <string>
#include <vector>

namespace tt {
class RegSet {
    struct value { std::vector<WCHAR> name; LONG missing; DWORD type; std::vector<BYTE> data; };
    struct key { HANDLE root, k; std::vector<value> old; std::vector<std::vector<WCHAR>> made; };
    std::vector<key> keys;
    template <class F> static F api(const char *name) { return (F)tt_builtin_lookup("advapi32", name); }
    using open_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    using create_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    using query_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    using set_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    using delete_t = LONG (WINAPI *)(HANDLE, const WCHAR *);
    using close_t = LONG (WINAPI *)(HANDLE);
public:
    RegSet() = default;
    RegSet(const RegSet &) = delete;
    RegSet &operator=(const RegSet &) = delete;
    ~RegSet() { for (auto &e : keys) api<close_t>("RegCloseKey")(e.k); }
    /* the key that the next set() calls write to, made if missing; path: NUL-terminated */
    LONG open(HANDLE root, const std::vector<WCHAR> &path)
    {
        key e = { root, nullptr, {}, {} };
        for (size_t i = 0; i < path.size(); i++) {   /* every level that is missing is made by us */
            if (path[i] && path[i] != u'\\') continue;
            std::vector<WCHAR> part(path.begin(), path.begin() + (ptrdiff_t)i);
            part.push_back(0);
            HANDLE k;
            LONG r = e.made.empty() ? api<open_t>("RegOpenKeyExW")(root, part.data(), 0, 1 /* KEY_QUERY_VALUE */, &k) : 2;
            if (!r) api<close_t>("RegCloseKey")(k);
            else if (r == 2 /* ERROR_FILE_NOT_FOUND */) e.made.push_back(part);
        }
        auto create = api<create_t>("RegCreateKeyExW");
        LONG r = create(root, path.data(), 0, nullptr, 0, 0x20007 /* KEY_WRITE | KEY_QUERY_VALUE */, nullptr, &e.k, nullptr);
        if (r == 5 /* ERROR_ACCESS_DENIED */) r = create(root, path.data(), 0, nullptr, 0, 0x20006 /* KEY_WRITE: old values unknown */, nullptr, &e.k, nullptr);
        if (!r) keys.push_back(std::move(e));
        else for (; !e.made.empty(); e.made.pop_back()) api<delete_t>("RegDeleteKeyW")(root, e.made.back().data());
        return r;
    }
    LONG set(const WCHAR *name, DWORD type, const void *data, size_t cb)
    {
        key &e = keys.back();
        value v = { std::vector<WCHAR>(name, name + tt_wcslen(name) + 1), 0, 0, {} };
        auto query = api<query_t>("RegQueryValueExW");
        DWORD n = 0;
        v.missing = query(e.k, name, nullptr, &v.type, nullptr, &n);
        if (!v.missing) { v.data.resize(n); v.missing = query(e.k, name, nullptr, &v.type, v.data.data(), &n); v.data.resize(n); }
        LONG r = api<set_t>("RegSetValueExW")(e.k, name, 0, type, (const BYTE *)data, (DWORD)cb);
        if (!r) e.old.push_back(std::move(v));
        return r;
    }
    LONG set(const char16_t *name, DWORD type, const void *data, size_t cb) { return set((const WCHAR *)name, type, data, cb); }
    void undo()
    {
        for (; !keys.empty(); keys.pop_back()) {
            key &e = keys.back();
            for (; e.made.empty() && !e.old.empty(); e.old.pop_back()) {   /* (a new key goes with its values) */
                value &v = e.old.back();
                if (!v.missing) api<set_t>("RegSetValueExW")(e.k, v.name.data(), 0, v.type, v.data.data(), (DWORD)v.data.size());
                else if (v.missing == 2) api<delete_t>("RegDeleteValueW")(e.k, v.name.data());
            }
            api<close_t>("RegCloseKey")(e.k);
            for (; !e.made.empty(); e.made.pop_back()) api<delete_t>("RegDeleteKeyW")(e.root, e.made.back().data());
        }
    }
};
}
