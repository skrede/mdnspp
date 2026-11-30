#ifndef HPP_GUARD_MDNSPP_RECORD_CACHE_H
#define HPP_GUARD_MDNSPP_RECORD_CACHE_H

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/cache_options.h"

#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_store.h"

#include <mutex>
#include <chrono>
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
    {
        if(auto ec = validate(); ec)
            throw std::system_error(ec);
    }

    record_cache(cache_options opts, std::error_code &ec)
        : m_options(std::move(opts))
        , m_store()
    {
        ec = validate();
        if(ec)
            m_options.goodbye_grace = std::chrono::seconds(1);
    }

    ~record_cache() = default;

    record_cache(const record_cache &) = delete;
    record_cache &operator=(const record_cache &) = delete;
    record_cache(record_cache &&) = delete;
    record_cache &operator=(record_cache &&) = delete;

    void insert(mdns_record_variant rec, endpoint origin)
    {
        auto key = detail::extract_name_type(rec);
        auto flush = detail::extract_cache_flush(rec);
        auto is_goodbye = detail::extract_ttl(rec) == 0;

        std::unique_lock lock(m_mutex);

        auto now = Clock::now();
        if (is_goodbye)
        {
            m_store.goodbye(key, rec, now, m_options.goodbye_grace);
            return;
        }

        auto flush_origin = origin;
        m_store.upsert(key, std::move(rec), std::move(origin), now);

        // RFC 6762 section 10.2: cache-flush handling
        if (flush)
            apply_cache_flush(key, flush_origin, now, lock);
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

    std::error_code validate() const noexcept
    {
        if(m_options.goodbye_grace.count() <= 0)
            return std::make_error_code(std::errc::invalid_argument);
        return {};
    }

    void apply_cache_flush(const key_type &key, const endpoint &origin, time_point now,
                           std::unique_lock<std::shared_mutex> &lock)
    {
        auto marks = detail::mark_cache_flush(m_store.range(key), origin, now, m_options.goodbye_grace);
        if (!marks.affected.empty() && m_options.on_cache_flush)
        {
            lock.unlock();
            m_options.on_cache_flush(marks.authoritative, std::move(marks.affected));
            lock.lock();
        }
    }
};

}

#endif
