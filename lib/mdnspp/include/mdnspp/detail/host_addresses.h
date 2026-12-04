#ifndef HPP_GUARD_MDNSPP_DETAIL_HOST_ADDRESSES_H
#define HPP_GUARD_MDNSPP_DETAIL_HOST_ADDRESSES_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/monitor_touched.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <map>
#include <vector>
#include <utility>
#include <variant>
#include <optional>

namespace mdnspp::detail {

inline std::optional<dns_name> address_owner(const mdns_record_variant &rec)
{
    if(const auto *a = std::get_if<record_a>(&rec))
        return a->name;
    if(const auto *aaaa = std::get_if<record_aaaa>(&rec))
        return aaaa->name;
    return std::nullopt;
}

template <typename Lookup>
address_lists host_lists(const dns_name &host, const Lookup &lookup)
{
    auto find = [&lookup](const dns_name &name, dns_type type) { return lookup.records(name, type); };
    return address_lists_of(host, find);
}

// A reconcile batch does not write the cache, so a host's lists stay valid for the whole batch.
class host_address_memo
{
public:
    explicit host_address_memo(std::map<dns_name, address_lists> seed)
        : m_lists(std::move(seed))
    {
    }

    template <typename Find>
    const address_lists &of(const dns_name &host, Find &find)
    {
        auto it = m_lists.find(host);
        if(it == m_lists.end())
            it = m_lists.emplace(host, address_lists_of(host, find)).first;
        return it->second;
    }

private:
    std::map<dns_name, address_lists> m_lists;
};

// Read before a packet's records are inserted, so that a later read shows whether the packet changed the host.
template <typename Lookup>
std::map<dns_name, address_lists> snapshot_hosts(const std::vector<mdns_record_variant> &records, const Lookup &lookup)
{
    std::map<dns_name, address_lists> hosts;
    for(const auto &rec : records)
    {
        auto host = address_owner(rec);
        if(host && !hosts.contains(*host))
            hosts.emplace(*host, host_lists(*host, lookup));
    }
    return hosts;
}

template <typename Lookup>
void touch_changed_hosts(touched_instances &touched, const std::map<dns_name, address_lists> &before,
                         const Lookup &lookup)
{
    for(const auto &[host, previous] : before)
    {
        auto current = host_lists(host, lookup);
        if(current != previous)
            touch_targeting(touched, host, lookup, touched.origin());
        touched.note_host(host, std::move(current));
    }
}

}

#endif
