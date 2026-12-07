#ifndef HPP_GUARD_MDNSPP_DETAIL_MULTICAST_HISTORY_H
#define HPP_GUARD_MDNSPP_DETAIL_MULTICAST_HISTORY_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/server_records.h"

#include "mdnspp/dns_name.h"

#include <map>
#include <chrono>
#include <vector>
#include <compare>
#include <cstddef>
#include <utility>
#include <optional>

namespace mdnspp::detail {

// Which of a server's own records went out by multicast, and when. A record without an entry counts as not
// multicast recently.
template <typename Clock>
class multicast_history
{
    struct key
    {
        std::vector<std::byte> owner;
        dns_type rtype;
        std::vector<std::byte> rdata;

        std::strong_ordering operator<=>(const key &) const = default;
    };

    struct entry
    {
        typename Clock::time_point stamp;
        std::chrono::seconds ttl;
    };

public:
    using time_point = typename Clock::time_point;

    multicast_history()
        : m_entries()
    {
    }

    std::size_t size() const noexcept { return m_entries.size(); }

    void stamp(const server_record &record, time_point now)
    {
        m_entries.insert_or_assign(key_of(record), entry{now, std::chrono::seconds{record.ttl}});
    }

    void erase(const server_record &record) { m_entries.erase(key_of(record)); }

    // RFC 6762 section 5.4: a QU question may be answered by unicast only if the record was multicast within the
    // last quarter of its TTL.
    bool quarter_ttl_elapsed(const server_record &record, time_point now) const
    {
        const auto found = m_entries.find(key_of(record));
        return found == m_entries.end() || quarter_elapsed(found->second, now);
    }

    // RFC 6762 section 6: no multicast of a record until a second after its last one, or 250 ms after it when
    // defending against a probe.
    std::optional<time_point> eligible_at(const server_record &record, bool probe_defense) const
    {
        const auto found = m_entries.find(key_of(record));
        if(found == m_entries.end())
            return std::nullopt;
        return found->second.stamp + (probe_defense ? std::chrono::milliseconds{250} : std::chrono::seconds{1});
    }

    void prune(time_point now)
    {
        std::erase_if(m_entries, [&](const auto &item)
        {
            return now - item.second.stamp > std::chrono::seconds{1} && quarter_elapsed(item.second, now);
        });
    }

private:
    std::map<key, entry> m_entries;

    static bool quarter_elapsed(const entry &item, time_point now)
    {
        return (now - item.stamp) * 4 > item.ttl;
    }

    static key key_of(const server_record &record)
    {
        std::vector<std::byte> owner = record.owner;
        for(std::byte &b : owner)
            b = static_cast<std::byte>(dns_name::ascii_fold(static_cast<char>(b)));
        return key{std::move(owner), record.rtype, record.rdata};
    }
};

}

#endif
