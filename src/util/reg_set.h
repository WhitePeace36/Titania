#pragma once
/* Registry values that only mean something together (a provider's DLL and function, in one key or several): when one
 * cannot be written, undo() puts the old values back and removes the keys that were made for them. What others wrote
 * meanwhile stays: undo() changes only values that are still ours and removes only keys without values. */
#include "titania.h"
#include <string>
#include <vector>

namespace tt {
class RegSet {
    struct value { std::vector<WCHAR> name; LONG missing; DWORD type; std::vector<BYTE> data; DWORD our_type; std::vector<BYTE> ours; };
    struct key { HANDLE root, k; std::vector<value> old; std::vector<std::vector<WCHAR>> made; };
    std::vector<key> keys;
    template <class F> static F api(const char *name) { return (F)tt_builtin_lookup("advapi32", name); }
    using create_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    using query_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    using set_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    using delete_t = LONG (WINAPI *)(HANDLE, const WCHAR *);
    using close_t = LONG (WINAPI *)(HANDLE);
    using open_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    using info_t = LONG (WINAPI *)(HANDLE, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *);
    static LONG read(HANDLE k, const WCHAR *name, DWORD &type, std::vector<BYTE> &data)
    {
        auto query = api<query_t>("RegQueryValueExW");
        LONG r;
        DWORD n = 0;
        do { data.resize(n); r = query(k, name, nullptr, &type, n ? data.data() : nullptr, &n); }
        while (r == 234 /* ERROR_MORE_DATA */ || (!r && n > data.size()));   /* (it grew meanwhile) */
        if (!r) data.resize(n);
        return r;
    }
    static void remove(HANDLE root, std::vector<std::vector<WCHAR>> &made)   /* the deepest first */
    {
        for (; !made.empty(); made.pop_back()) {
            HANDLE k;
            DWORD values = 0;
            if (api<open_t>("RegOpenKeyExW")(root, made.back().data(), 0, 1 /* KEY_QUERY_VALUE */, &k)) continue;
            LONG r = api<info_t>("RegQueryInfoKeyW")(k, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &values, nullptr, nullptr, nullptr, nullptr);
            api<close_t>("RegCloseKey")(k);
            if (!r && !values) api<delete_t>("RegDeleteKeyW")(root, made.back().data());   /* (refused when it has subkeys) */
        }
    }
public:
    RegSet() = default;
    RegSet(const RegSet &) = delete;
    RegSet &operator=(const RegSet &) = delete;
    ~RegSet() { for (auto &e : keys) api<close_t>("RegCloseKey")(e.k); }
    /* the key that the next set() calls write to, made if missing; path: NUL-terminated */
    LONG open(HANDLE root, const std::vector<WCHAR> &path)
    {
        key e = { root, nullptr, {}, {} };
        auto create = api<create_t>("RegCreateKeyExW");
        for (size_t i = 0; i < path.size(); i++) {   /* level by level: the registry says which of them are ours */
            if (path[i] && path[i] != u'\\') continue;
            std::vector<WCHAR> part(path.begin(), path.begin() + (ptrdiff_t)i);
            part.push_back(0);
            HANDLE k;
            DWORD disp = 0;
            if (create(root, part.data(), 0, nullptr, 0, 0x20000 /* READ_CONTROL */, nullptr, &k, &disp)) continue;   /* (the whole path tells) */
            api<close_t>("RegCloseKey")(k);
            if (disp == 1 /* REG_CREATED_NEW_KEY */) e.made.push_back(part);
        }
        LONG r = create(root, path.data(), 0, nullptr, 0, 0x20007 /* KEY_WRITE | KEY_QUERY_VALUE */, nullptr, &e.k, nullptr);
        if (r == 5 /* ERROR_ACCESS_DENIED */) r = create(root, path.data(), 0, nullptr, 0, 0x20006 /* KEY_WRITE: old values unknown */, nullptr, &e.k, nullptr);
        if (!r) keys.push_back(std::move(e));
        else remove(root, e.made);
        return r;
    }
    LONG set(const WCHAR *name, DWORD type, const void *data, size_t cb)
    {
        key &e = keys.back();
        value v = { std::vector<WCHAR>(name, name + tt_wcslen(name) + 1), 0, 0, {}, type, { (const BYTE *)data, (const BYTE *)data + cb } };
        v.missing = read(e.k, name, v.type, v.data);
        LONG r = api<set_t>("RegSetValueExW")(e.k, name, 0, type, (const BYTE *)data, (DWORD)cb);
        if (!r) e.old.push_back(std::move(v));
        return r;
    }
    LONG set(const char16_t *name, DWORD type, const void *data, size_t cb) { return set((const WCHAR *)name, type, data, cb); }
    void undo()
    {
        for (; !keys.empty(); keys.pop_back()) {
            key &e = keys.back();
            for (; !e.old.empty(); e.old.pop_back()) {
                value &v = e.old.back();
                DWORD type = 0;
                std::vector<BYTE> now;
                LONG r = read(e.k, v.name.data(), type, now);
                if (r == 2 || (!r && (type != v.our_type || now != v.ours))) continue;   /* another deleted or changed it */
                if (!v.missing) api<set_t>("RegSetValueExW")(e.k, v.name.data(), 0, v.type, v.data.data(), (DWORD)v.data.size());
                else if (v.missing == 2) api<delete_t>("RegDeleteValueW")(e.k, v.name.data());
            }
            api<close_t>("RegCloseKey")(e.k);
            remove(e.root, e.made);
        }
    }
};
}
