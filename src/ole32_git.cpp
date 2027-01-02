/*
 * CLSID_StdGlobalInterfaceTable: the process-wide table through which threads hand interface pointers to each other's
 * apartments. Each entry is the interface's table marshal data; the caller gets a proxy (or, in the same apartment, the
 * pointer itself).
 */
#include "titania.h"
#include "com.h"
#include "istream.h"
#include "util/call_refs.h"
#include "util/com_publish.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/rwlock.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include <pthread.h>
#include <map>
#include <new>

namespace tt_git {
struct IGlobalInterfaceTable : tt::IUnknown {
    virtual HRESULT WINAPI RegisterInterfaceInGlobal(tt::IUnknown *unk, const GUID &iid, DWORD *cookie) = 0;
    virtual HRESULT WINAPI RevokeInterfaceFromGlobal(DWORD cookie) = 0;
    virtual HRESULT WINAPI GetInterfaceFromGlobal(DWORD cookie, const GUID &iid, void **out) = 0;
};
}
namespace {
TT_GUID(CLSID_StdGlobalInterfaceTable, 0x00000323, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IGlobalInterfaceTable, 0x00000146, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
constexpr DWORD MSHCTX_INPROC = 3, MSHLFLAGS_TABLESTRONG = 1;

#define OLE32_FN(name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "ole32", "" name); })
typedef HRESULT (WINAPI *create_stream_t)(HANDLE, BOOL, IStream_ **);
typedef HRESULT (WINAPI *marshal_t)(IStream_ *, const GUID &, tt::IUnknown *, DWORD, void *, DWORD);
typedef HRESULT (WINAPI *unmarshal_t)(IStream_ *, const GUID &, void **);
typedef HRESULT (WINAPI *release_data_t)(IStream_ *);

pthread_rwlock_t lock = PTHREAD_RWLOCK_INITIALIZER;
std::map<DWORD, IStream_ *> *entries;
DWORD next_cookie = 0x100;   /* 0 is never a cookie */

class Git final : public tt_git::IGlobalInterfaceTable {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        HRESULT hr = tt_com_qi_check1(tt_refiid_ptr(iid), out, &IID_IGlobalInterfaceTable, true);
        if (hr != S_OK) return hr;
        return tt_com_qi_publish(out, static_cast<tt_git::IGlobalInterfaceTable *>(this)) ? S_OK : E_POINTER;
    }
    ULONG WINAPI AddRef() override { return 1; }    /* one for the process */
    ULONG WINAPI Release() override { return 1; }
    HRESULT WINAPI RegisterInterfaceInGlobal(tt::IUnknown *unk, const GUID &iid, DWORD *cookie) override
    {
        if (!unk || !cookie) return E_INVALIDARG;
        if (!tt::com_poke_u32_ms(cookie, 0)) return E_POINTER;
        if (!tt_probe_guid_ref(iid)) return E_POINTER;   /* as Windows: the object is kept, not the interface; GetInterfaceFromGlobal asks it for the IID it wants */
        if (!tt_probe_com_iface(unk, 3, true)) return E_POINTER;
        IStream_ *s = nullptr;
        HRESULT hr = OLE32_FN("CreateStreamOnHGlobal", create_stream_t)(nullptr, TRUE, &s);
        if (hr < 0) return hr;
        tt::CallRefs refs;
        refs.hold(s);
        hr = OLE32_FN("CoMarshalInterface", marshal_t)(s, IID_IUnknown, unk, MSHCTX_INPROC, nullptr, MSHLFLAGS_TABLESTRONG);
        if (hr < 0) return hr;
        std::map<DWORD, IStream_ *> *new_map = nullptr;
        if (!__atomic_load_n(&entries, __ATOMIC_ACQUIRE)) {
            new_map = new (std::nothrow) std::map<DWORD, IStream_ *>;
            if (!new_map) {
                s->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
                OLE32_FN("CoReleaseMarshalData", release_data_t)(s);
                return E_OUTOFMEMORY;
            }
        }
        DWORD c = 0;
        if (tt::try_alloc_probe(sizeof(std::pair<const DWORD, IStream_ *>) + 64u)) {
            tt::SysvScopedWrLock l(lock);
            if (!entries) {
                __atomic_store_n(&entries, new_map, __ATOMIC_RELEASE);
                new_map = nullptr;
            }
            if (entries) {
                DWORD start = next_cookie ? next_cookie : 1;
                DWORD cand = start;
                do {
                    if (entries->find(cand) == entries->end()) {
                        c = cand;
                        next_cookie = (cand + 1) ? (cand + 1) : 1;
                        (*entries)[c] = s;
                        break;
                    }
                    cand = (cand + 1) ? (cand + 1) : 1;
                } while (cand != start);
            }
        }
        delete new_map;
        if (c) {
            if (!tt::com_poke_u32_ms(cookie, c)) {
                bool mine = false;
                {
                    tt::SysvScopedWrLock l(lock);
                    auto it = entries ? entries->find(c) : std::map<DWORD, IStream_ *>::iterator{};
                    if (entries && it != entries->end() && it->second == s) {
                        entries->erase(it);
                        mine = true;
                    }
                }
                if (mine) {
                    s->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
                    OLE32_FN("CoReleaseMarshalData", release_data_t)(s);
                } else {
                    refs.give(s);
                }
                return E_POINTER;
            }
            refs.give(s);
            return S_OK;
        }
        s->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
        OLE32_FN("CoReleaseMarshalData", release_data_t)(s);
        return E_OUTOFMEMORY;
    }
    HRESULT WINAPI RevokeInterfaceFromGlobal(DWORD cookie) override
    {
        IStream_ *s = nullptr;
        {
            tt::SysvScopedWrLock l(lock);
            auto it = entries ? entries->find(cookie) : std::map<DWORD, IStream_ *>::iterator{};
            if (!entries || it == entries->end()) return E_INVALIDARG;
            s = it->second;
            entries->erase(it);
        }
        tt::CallRefs refs;
        refs.hold(s);
        s->Seek(0, 0 /* STREAM_SEEK_SET */, nullptr);
        return OLE32_FN("CoReleaseMarshalData", release_data_t)(s);
    }
    HRESULT WINAPI GetInterfaceFromGlobal(DWORD cookie, const GUID &iid, void **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke(out, (void *)nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_POINTER;
        IStream_ *s = nullptr;   /* a clone: the position belongs to this call */
        {
            tt::SysvScopedRdLock l(lock);
            auto it = entries ? entries->find(cookie) : std::map<DWORD, IStream_ *>::iterator{};
            if (!entries || it == entries->end()) return E_INVALIDARG;
            HRESULT hr = it->second->Clone(&s);
            if (hr < 0) return hr;
        }
        tt::CallRefs refs;
        refs.hold(s);
        s->Seek(0, 0, nullptr);
        void *iface = nullptr;
        HRESULT hr = OLE32_FN("CoUnmarshalInterface", unmarshal_t)(s, g, &iface);
        if (hr < 0) return hr;
        if (!tt::com_poke_ptr_ms(out, iface)) {
            if (iface) tt_com_release_safe_ms(iface);
            return E_POINTER;
        }
        return hr;
    }
};
Git git;
HRESULT create_git(const GUID &iid, void **out) { return git.QueryInterface(iid, out); }
TT_COM_CLASS(StdGlobalInterfaceTable, CLSID_StdGlobalInterfaceTable, create_git)
}
