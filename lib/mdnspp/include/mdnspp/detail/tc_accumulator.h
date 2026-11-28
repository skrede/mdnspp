#ifndef HPP_GUARD_MDNSPP_DETAIL_TC_ACCUMULATOR_H
#define HPP_GUARD_MDNSPP_DETAIL_TC_ACCUMULATOR_H

#include "mdnspp/detail/tc_session.h"
#include "mdnspp/detail/tc_deadline.h"
#include "mdnspp/detail/hash_combine.h"

#include "mdnspp/endpoint.h"

#include <span>
#include <tuple>
#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <algorithm>
#include <functional>
#include <unordered_map>

namespace mdnspp::detail {

struct endpoint_hash
{
    std::size_t operator()(const endpoint &ep) const noexcept
    {
        auto h1 = std::hash<std::string>{}(ep.address);
        auto h2 = std::hash<uint16_t>{}(ep.port);
        return hash_combine(h1, h2);
    }
};

enum class tc_merge : uint8_t
{
    none,
    retained,
    dropped
};

// Holds one truncated-query session per source (RFC 6762 section 7.2). Each session carries its own drain
// deadline; the owner arms one timer for the earliest deadline and drains every expired session on fire.
template <typename Clock = std::chrono::steady_clock>
class tc_accumulator
{
    using time_point = typename Clock::time_point;

    struct entry
    {
        tc_session session;
        time_point first;
        time_point deadline;
        uint64_t opened;
    };

public:
    // Bounds memory growth from spoofed source endpoints; when full, the entry with the oldest first
    // packet is dropped, not the earliest deadline, which a busy source can keep pushing out.
    static constexpr std::size_t max_pending_sources = 64;

    tc_accumulator()
        : m_opened(0)
        , m_entries()
    {
    }

    bool open(const endpoint &source, std::span<const std::byte> packet, std::chrono::milliseconds wait)
    {
        tc_session session;
        session.add(packet);
        if(session.question_count() == 0)
            return false;

        m_entries.erase(source);
        if(m_entries.size() >= max_pending_sources)
            drop_oldest();

        auto now = Clock::now();
        m_entries.emplace(source, entry{std::move(session), now, now + wait, m_opened++});
        return true;
    }

    tc_merge merge(const endpoint &source, std::span<const std::byte> packet)
    {
        auto it = m_entries.find(source);
        if(it == m_entries.end())
            return tc_merge::none;
        return it->second.session.add(packet) ? tc_merge::retained : tc_merge::dropped;
    }

    std::optional<tc_session> finish(const endpoint &source, std::span<const std::byte> packet)
    {
        auto it = m_entries.find(source);
        if(it == m_entries.end())
            return std::nullopt;
        it->second.session.add(packet);
        auto session = std::move(it->second.session);
        m_entries.erase(it);
        return session;
    }

    void extend(const endpoint &source, std::chrono::milliseconds wait, std::chrono::milliseconds cap)
    {
        auto it = m_entries.find(source);
        if(it == m_entries.end())
            return;
        auto &e = it->second;
        e.deadline = extended_deadline(e.first, e.deadline, Clock::now(), wait, cap);
    }

    std::optional<time_point> next_deadline() const
    {
        std::optional<time_point> earliest;
        for(const auto &[source, e] : m_entries)
        {
            if(!earliest.has_value() || e.deadline < *earliest)
                earliest = e.deadline;
        }
        return earliest;
    }

    std::vector<std::pair<endpoint, tc_session>> take_expired(time_point now)
    {
        auto due = extract_due(now);
        std::ranges::sort(due, [](const auto &a, const auto &b)
        {
            return std::tie(a.second.deadline, a.second.opened) < std::tie(b.second.deadline, b.second.opened);
        });

        std::vector<std::pair<endpoint, tc_session>> expired;
        expired.reserve(due.size());
        for(auto &[source, e] : due)
            expired.emplace_back(source, std::move(e.session));
        return expired;
    }

    void clear() noexcept { m_entries.clear(); }

    bool empty() const noexcept { return m_entries.empty(); }

    std::size_t size() const noexcept { return m_entries.size(); }

    bool has_pending(const endpoint &source) const
    {
        return m_entries.contains(source);
    }

private:
    uint64_t m_opened;
    std::unordered_map<endpoint, entry, endpoint_hash> m_entries;

    std::vector<std::pair<endpoint, entry>> extract_due(time_point now)
    {
        std::vector<std::pair<endpoint, entry>> due;
        for(auto it = m_entries.begin(); it != m_entries.end();)
        {
            if(now < it->second.deadline)
            {
                ++it;
                continue;
            }
            due.emplace_back(it->first, std::move(it->second));
            it = m_entries.erase(it);
        }
        return due;
    }

    void drop_oldest()
    {
        auto oldest = std::ranges::min_element(m_entries, [](const auto &a, const auto &b)
        {
            return std::tie(a.second.first, a.second.opened) < std::tie(b.second.first, b.second.opened);
        });
        if(oldest != m_entries.end())
            m_entries.erase(oldest);
    }
};

}

#endif
