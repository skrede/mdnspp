#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_OWN_HISTORY_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_OWN_HISTORY_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/server_record_match.h"

#include "mdnspp/records.h"
#include "mdnspp/service_info.h"

#include <deque>
#include <chrono>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

namespace mdnspp::detail {

struct announced_record
{
    std::vector<std::byte> owner;
    dns_type rtype;
    std::vector<std::byte> rdata;
    bool shared;

    bool operator==(const announced_record &) const = default;
};

// Identities a server announced recently: an announcement of the identity before an update can still arrive,
// looped back or delayed by the network, and is then no conflict.
template <typename Clock>
class announced_history
{
    struct entry
    {
        service_info info;
        typename Clock::time_point stamp;
    };

public:
    static constexpr std::size_t capacity = 8;
    static constexpr std::chrono::seconds window{10};

    announced_history()
        : m_entries()
    {
    }

    void record(const service_info &info)
    {
        const typename Clock::time_point now = Clock::now();
        prune(now);
        if(!m_entries.empty() && same_identity(m_entries.back().info, info))
        {
            m_entries.back().stamp = now;
            return;
        }
        m_entries.push_back(entry{info, now});
        if(m_entries.size() > capacity)
            m_entries.pop_front();
    }

    bool recognizes(const mdns_record_variant &rec) const
    {
        const typename Clock::time_point now = Clock::now();
        return std::ranges::any_of(m_entries, [&](const entry &candidate)
        {
            return now - candidate.stamp <= window && record_matches_ours(rec, candidate.info);
        });
    }

private:
    std::deque<entry> m_entries;

    void prune(typename Clock::time_point now)
    {
        while(!m_entries.empty() && now - m_entries.front().stamp > window)
            m_entries.pop_front();
    }

    static bool same_identity(const service_info &a, const service_info &b)
    {
        return a.service_name == b.service_name && a.service_type == b.service_type && a.hostname == b.hostname
            && a.port == b.port && a.priority == b.priority && a.weight == b.weight
            && a.address_ipv4 == b.address_ipv4 && a.address_ipv6 == b.address_ipv6
            && a.txt_records == b.txt_records;
    }
};

}

#endif
