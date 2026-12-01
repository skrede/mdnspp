#ifndef HPP_GUARD_MDNSPP_RECORD_CACHE_H
#define HPP_GUARD_MDNSPP_RECORD_CACHE_H

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/cache_options.h"

#include "mdnspp/detail/cache_validate.h"
#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_flush.h"
#include "mdnspp/detail/record_cache_store.h"

#include <mutex>
#include <chrono>
#include <memory>
#include <vector>
#include <utility>
#include <shared_mutex>
#include <system_error>

namespace mdnspp {

namespace detail {

template <typename Clock>
struct record_cache_access;

}

template <typename Clock = std::chrono::steady_clock>
class record_cache
{
    friend struct detail::record_cache_access<Clock>;

    using time_point = typename Clock::time_point;
    using key_type = detail::record_name_type;

public:
    explicit record_cache(cache_options opts = {})
        : m_options(std::move(opts))
        , m_store()
        , m_alive(std::make_shared<bool>(true))
        , m_pinned_cb()
    {
        if(auto ec = detail::validate_cache_options(m_options); ec)
            throw std::system_error(ec);
    }

    record_cache(cache_options opts, std::error_code &ec)
        : m_options(std::move(opts))
        , m_store()
        , m_alive(std::make_shared<bool>(true))
        , m_pinned_cb()
    {
        ec = detail::validate_cache_options(m_options);
        if(ec)
            detail::clamp_cache_options(m_options);
    }

    ~record_cache() = default;

    record_cache(const record_cache &) = delete;
    record_cache &operator=(const record_cache &) = delete;
    record_cache(record_cache &&) = delete;
    record_cache &operator=(record_cache &&) = delete;

    void insert(mdns_record_variant rec, endpoint origin)
    {
        auto key = detail::extract_name_type(rec);
        auto flush = starts_flush(key, rec);

        std::unique_lock lock(m_mutex);

        auto now = Clock::now();
        if (detail::extract_ttl(rec) == 0)
        {
            m_store.goodbye(key, rec, now, m_options.goodbye_grace);
            return;
        }

        auto stored = m_store.upsert(key, std::move(rec), std::move(origin), now, caps(), m_pinned_cb);
        auto marks = flush ? detail::mark_cache_flush(m_store.range(key), stored.slot->second.generation, now)
                           : detail::cache_flush_marks{};
        lock.unlock();

        notify(std::move(stored.evicted), std::move(marks));
    }

    std::vector<cache_entry> find(dns_name name, dns_type type, dns_class rclass = dns_class::in) const
    {
        std::shared_lock lock(m_mutex);

        auto now = Clock::now();
        std::vector<cache_entry> result;

        auto [it, end] = m_store.range(key_type{std::move(name), type, rclass});
        for (; it != end; ++it)
            result.push_back(detail::to_cache_entry(it->second, now));

        return result;
    }

    std::vector<cache_entry> snapshot() const
    {
        std::shared_lock lock(m_mutex);

        auto now = Clock::now();
        std::vector<cache_entry> result;
        result.reserve(m_store.size());

        for (const auto &[key, entry] : m_store.entries())
            result.push_back(detail::to_cache_entry(entry, now));

        return result;
    }

    std::vector<cache_entry> erase_expired()
    {
        std::unique_lock lock(m_mutex);

        auto expired = m_store.take_expired(Clock::now());

        lock.unlock();

        if (!expired.empty() && m_options.on_expired)
        {
            auto callback_copy = expired;
            m_options.on_expired(std::move(callback_copy));
        }

        return expired;
    }

private:
    cache_options m_options;
    detail::record_cache_store<time_point> m_store;
    mutable std::shared_mutex m_mutex;
    std::shared_ptr<bool> m_alive;

    // Runs under the exclusive lock while a victim is chosen: it must not call this cache or take a lock that a
    // holder of this lock may wait for.
    detail::pinned_predicate m_pinned_cb;

    // RFC 6762 section 10.2: the cache-flush bit must never be set on a shared record, and a PTR is shared.
    static bool starts_flush(const key_type &key, const mdns_record_variant &rec)
    {
        return detail::extract_cache_flush(rec) && key.type != dns_type::ptr;
    }

    detail::cache_caps caps() const noexcept
    {
        return {m_options.max_entries, m_options.max_entries_per_origin, m_options.max_entries_per_rrset};
    }

    // An eviction callback may destroy the cache, in which case nothing of it is read again.
    void notify(std::vector<cache_entry> evicted, detail::cache_flush_marks marks)
    {
        const std::weak_ptr<bool> guard = m_alive;
        if (!evicted.empty() && m_options.on_evicted)
            m_options.on_evicted(std::move(evicted));
        if (guard.expired())
            return;
        if (!marks.affected.empty() && m_options.on_cache_flush)
            m_options.on_cache_flush(marks.authoritative, std::move(marks.affected));
    }
};

}

#endif
