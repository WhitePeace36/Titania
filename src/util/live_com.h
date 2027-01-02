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
#include "try_alloc.h"
#include "sysv_lock.h"
#include <pthread.h>
#include <initializer_list>
#include <new>
#include <unordered_map>

namespace tt {

template <class T, class I> struct LiveSet {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<const void *, T *> map;

    bool add(T *obj)
    {
        if (!obj) return false;
        SysvScopedLock l(lock);
        const void *key = static_cast<const void *>(static_cast<I *>(obj));
        auto it = map.find(key);
        if (it != map.end()) {
            it->second = obj;
            return true;
        }
        size_t next_sz = 0, bc = map.bucket_count();
        size_t need = sizeof(std::pair<const void *, T *>) + 4u * sizeof(void *) + 64u;
        if (!checked_add(map.size(), (size_t)1, &next_sz)) return false;
        if (next_sz >= bc) {
            size_t grow_b = bc < 16u ? 16u : bc;
            size_t bucket_bytes = 0, total = 0;
            if (!checked_mul(grow_b, 3u * sizeof(void *), &bucket_bytes) ||
                !checked_add(need, bucket_bytes, &total))
                return false;
            need = total;
        }
        if (!try_alloc_probe(need)) return false;
        map.emplace(key, obj);
        return true;
    }
    void remove(T *obj)
    {
        SysvScopedLock l(lock);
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
    static inline LiveSet<Derived, I> *s_live_ = nullptr;
    static WINAPI __attribute__((noinline, cold)) LiveSet<Derived, I> *live_init_slow()
    {
        alignas(LiveSet<Derived, I>) static unsigned char storage[sizeof(LiveSet<Derived, I>)];
        static auto *s = new (storage) LiveSet<Derived, I>();
        __atomic_store_n(&s_live_, s, __ATOMIC_RELEASE);
        return s;
    }
public:
    static LiveSet<Derived, I> &live()
    {
        LiveSet<Derived, I> *p = __atomic_load_n(&s_live_, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *live_init_slow();
    }
    bool publish() { return live().add(static_cast<Derived *>(this)); }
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

    static WINAPI __attribute__((noinline, cold)) void destroy_zero(LiveCom *self)
    {
        self->unreg();
        delete static_cast<Derived *>(self);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI __attribute__((no_stack_protector)) Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_zero(this);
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
