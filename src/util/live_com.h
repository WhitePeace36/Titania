#pragma once
/*
 * Live-instance registry for COM objects whose internal C++ pointer must be recovered from
 * guest-supplied interface pointers without calling guest QueryInterface() or trusting raw vptrs.
 *
 * Objects are NOT registered in their constructor: callers invoke publish() only after all fields
 * are initialized, right before exposing the pointer. Release() unregisters before delete (and the
 * destructor defensively unregisters again) while acquire() validates membership and atomically
 * increments refcount > 0 under the registry mutex.
 */
#include "titania.h"
#include "com.h"
#include <pthread.h>
#include <initializer_list>
#include <unordered_map>

namespace tt {

template <class T, class I> struct LiveSet {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<const void *, T *> map;

    void add(T *obj)
    {
        ScopedLock l(lock);
        map[static_cast<const void *>(static_cast<I *>(obj))] = obj;
    }
    void remove(T *obj)
    {
        ScopedLock l(lock);
        auto it = map.find(static_cast<const void *>(static_cast<I *>(obj)));
        if (it != map.end() && it->second == obj) map.erase(it);
    }
    ComPtr<T> acquire(const void *p)
    {
        if (!p) return {};
        ScopedLock l(lock);
        auto it = map.find(p);
        if (it == map.end() || !it->second->try_addref()) return {};
        return ComPtr<T>(it->second);
    }
};

template <class Derived, class I> class LiveCom : public I {
    LONG refs_ = 1;
public:
    static LiveSet<Derived, I> &live()
    {
        static auto *s = new LiveSet<Derived, I>();
        return *s;
    }
    void publish() { live().add(static_cast<Derived *>(this)); }
    void unreg() { live().remove(static_cast<Derived *>(this)); }
    ~LiveCom() { unreg(); }

    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs_, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs_, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    static ComPtr<Derived> acquire(const void *p) { return live().acquire(p); }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) {
            unreg();
            delete static_cast<Derived *>(this);
        }
        return (ULONG)r;
    }
protected:
    HRESULT qi(const GUID &iid, void **out, std::initializer_list<const GUID *> iids)
    {
        const GUID *piid = tt_refiid_ptr(iid);
        HRESULT hr = iids.size() <= 1
            ? tt_com_qi_check1(piid, out, iids.size() ? *iids.begin() : nullptr, true)
            : tt_com_qi_check(piid, out, iids.begin(), iids.size(), true);
        if (hr != S_OK) return hr;
        AddRef();
        return tt_com_qi_publish_ref(out, static_cast<I *>(this), static_cast<I *>(this));
    }
};

} // namespace tt
