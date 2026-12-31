/*
 * Small bounded O(1) LRU map backed by std::unordered_map + std::list with
 * stored list iterators (splice to back on hit/update, exact O(1) erase,
 * evicts oldest entry at front when at capacity).
 * Header-only, -fno-exceptions -fno-rtti clean.
 */
#ifndef TT_UTIL_LRU_MAP_H
#define TT_UTIL_LRU_MAP_H

#include "try_alloc.h"
#include <iterator>
#include <list>
#include <stddef.h>
#include <unordered_map>
#include <utility>

namespace tt {

template <typename K, typename V, typename Hash = std::hash<K>>
class LruMap {
    struct Entry {
        V val;
        typename std::list<K>::iterator it;
    };
    std::list<K> order_;
    std::unordered_map<K, Entry, Hash> map_;

public:
    LruMap() = default;
    LruMap(const LruMap &) = delete;
    LruMap &operator=(const LruMap &) = delete;
    LruMap(LruMap &&) noexcept = default;
    LruMap &operator=(LruMap &&) noexcept = default;

    size_t size() const { return map_.size(); }
    bool empty() const { return map_.empty(); }
    void clear() { map_.clear(); order_.clear(); }

    V *find(const K &k)
    {
        auto it = map_.find(k);
        if (it == map_.end()) return nullptr;
        order_.splice(order_.end(), order_, it->second.it);
        return &it->second.val;
    }

    V &put(const K &k, V v, size_t max_entries)
    {
        auto it = map_.find(k);
        if (it != map_.end()) {
            it->second.val = std::move(v);
            order_.splice(order_.end(), order_, it->second.it);
            return it->second.val;
        }
        while (max_entries && map_.size() >= max_entries && !order_.empty()) {
            map_.erase(order_.front());
            order_.pop_front();
        }
        order_.push_back(k);
        auto lit = std::prev(order_.end());
        auto r = map_.emplace(k, Entry{ std::move(v), lit });
        return r.first->second.val;
    }

    V *try_put(const K &k, const V &v, size_t max_entries, size_t extra_bytes = 0)
    {
        auto it = map_.find(k);
        if (it != map_.end()) {
            if (extra_bytes && !tt::try_alloc_probe(extra_bytes)) return nullptr;
            it->second.val = v;
            order_.splice(order_.end(), order_, it->second.it);
            return &it->second.val;
        }
        size_t list_extra = 0;
        if (__builtin_add_overflow(sizeof(K) + 64u, extra_bytes, &list_extra) ||
            !tt::try_hash_insert_probe(map_, list_extra))
            return nullptr;
        while (max_entries && map_.size() >= max_entries && !order_.empty()) {
            map_.erase(order_.front());
            order_.pop_front();
        }
        order_.push_back(k);
        auto lit = std::prev(order_.end());
        auto r = map_.emplace(k, Entry{ v, lit });
        return &r.first->second.val;
    }

    V &get_or_insert(const K &k, V def, size_t max_entries)
    {
        auto it = map_.find(k);
        if (it != map_.end()) {
            order_.splice(order_.end(), order_, it->second.it);
            return it->second.val;
        }
        return put(k, std::move(def), max_entries);
    }

    V *try_put(const K &k, V &&v, size_t max_entries, size_t key_extra_bytes = 0)
    {
        auto it = map_.find(k);
        if (it != map_.end()) {
            it->second.val = std::move(v);
            order_.splice(order_.end(), order_, it->second.it);
            return &it->second.val;
        }
        size_t list_need = sizeof(K) + 2u * sizeof(void *) + 32u;
        size_t key_slack = 0, map_need = 0, total = 0;
        if (__builtin_mul_overflow(key_extra_bytes, (size_t)2u, &key_slack) ||
            !tt::hash_insert_probe_bytes(map_, &map_need, list_need) ||
            __builtin_add_overflow(map_need, key_slack, &total) ||
            !tt::try_alloc_probe(total))
            return nullptr;
        while (max_entries && map_.size() >= max_entries && !order_.empty()) {
            map_.erase(order_.front());
            order_.pop_front();
        }
        order_.push_back(k);
        auto lit = std::prev(order_.end());
        auto r = map_.emplace(k, Entry{ std::move(v), lit });
        return &r.first->second.val;
    }

    V *try_get_or_insert(const K &k, V def, size_t max_entries, size_t key_extra_bytes = 0)
    {
        auto it = map_.find(k);
        if (it != map_.end()) {
            order_.splice(order_.end(), order_, it->second.it);
            return &it->second.val;
        }
        return try_put(k, std::move(def), max_entries, key_extra_bytes);
    }

    bool erase(const K &k)
    {
        auto it = map_.find(k);
        if (it == map_.end()) return false;
        order_.erase(it->second.it);
        map_.erase(it);
        return true;
    }

    template <typename Pred>
    void erase_if(Pred pred)
    {
        for (auto it = map_.begin(); it != map_.end(); ) {
            if (pred(it->first, it->second.val)) {
                order_.erase(it->second.it);
                it = map_.erase(it);
            } else {
                ++it;
            }
        }
    }
};

} /* namespace tt */

#endif
