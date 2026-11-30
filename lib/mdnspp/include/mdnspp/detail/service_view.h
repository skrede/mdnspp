#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVICE_VIEW_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVICE_VIEW_H

#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/resolved_service.h"

#include <tuple>
#include <ranges>
#include <string>
#include <vector>
#include <variant>
#include <optional>
#include <algorithm>
#include <functional>

namespace mdnspp::detail {

struct derived_instance
{
    bool ptr_present{false};
    std::optional<resolved_service> service{};
};

// RFC 6762 section 10.2: a record marked for a cache flush is already invalid, but it only leaves the cache a
// second later. It is ignored while an unmarked record of its name and type is cached; when every record is marked
// none replaced it, so all are kept.
inline void drop_superseded(std::vector<cached_record> &found)
{
    auto pending = [](const cached_record &cached) { return cached.flush_pending; };
    if (std::ranges::any_of(found, std::not_fn(pending)))
        std::erase_if(found, pending);
}

template <typename Record, typename Find>
std::vector<cached_record> records_of(const dns_name &name, dns_type type, Find &find)
{
    auto found = find(name, type);
    std::erase_if(found, [](const cached_record &cached) {
        return !std::holds_alternative<Record>(cached.entry.record);
    });
    drop_superseded(found);
    return found;
}

template <typename Find>
bool ptr_names_instance(const dns_name &type, const dns_name &instance, Find &find)
{
    auto ptrs = records_of<record_ptr>(type, dns_type::ptr, find);
    return std::ranges::any_of(ptrs, [&](const cached_record &cached) {
        return std::get<record_ptr>(cached.entry.record).ptr_name == instance;
    });
}

inline bool srv_precedes(const cached_record &lhs, const cached_record &rhs)
{
    const auto &a = std::get<record_srv>(lhs.entry.record);
    const auto &b = std::get<record_srv>(rhs.entry.record);
    return std::tie(a.priority, b.weight, a.srv_name, a.port) < std::tie(b.priority, a.weight, b.srv_name, b.port);
}

template <typename Record, typename Find>
std::vector<std::string> addresses_of(const dns_name &host, dns_type type, Find &find)
{
    std::vector<std::string> addresses;
    for (const auto &cached : records_of<Record>(host, type, find))
        addresses.push_back(std::get<Record>(cached.entry.record).address_string);
    std::ranges::sort(addresses);
    addresses.erase(std::ranges::unique(addresses).begin(), addresses.end());
    return addresses;
}

inline bool txt_precedes(const std::vector<service_txt> &lhs, const std::vector<service_txt> &rhs)
{
    return std::ranges::lexicographical_compare(lhs, rhs, [](const service_txt &a, const service_txt &b) {
        return std::tie(a.key, a.value) < std::tie(b.key, b.value);
    });
}

template <typename Find>
std::vector<service_txt> merged_txt(const dns_name &instance, Find &find)
{
    std::vector<std::vector<service_txt>> lists;
    for (const auto &cached : records_of<record_txt>(instance, dns_type::txt, find))
        lists.push_back(std::get<record_txt>(cached.entry.record).entries);
    std::ranges::sort(lists, txt_precedes);

    std::vector<service_txt> merged;
    for (const auto &entry : lists | std::views::join)
    {
        auto same_key = [&](const service_txt &kept) { return kept.key == entry.key; };
        if (std::ranges::none_of(merged, same_key))
            merged.push_back(entry);
    }
    return merged;
}

template <typename Find>
resolved_service service_from(const dns_name &instance, const std::vector<cached_record> &srvs, Find &find)
{
    const auto &anchor = *std::ranges::min_element(srvs, srv_precedes);
    const auto &srv = std::get<record_srv>(anchor.entry.record);
    return resolved_service{
        .instance_name = instance,
        .hostname = srv.srv_name,
        .port = srv.port,
        .txt_entries = merged_txt(instance, find),
        .ipv4_addresses = addresses_of<record_a>(srv.srv_name, dns_type::a, find),
        .ipv6_addresses = addresses_of<record_aaaa>(srv.srv_name, dns_type::aaaa, find),
        .ttl_remaining = anchor.entry.ttl_remaining,
        .wire_ttl = anchor.entry.wire_ttl,
    };
}

template <typename Find>
derived_instance derive_instance(const dns_name &type, const dns_name &instance, Find &&find)
{
    derived_instance derived;
    derived.ptr_present = ptr_names_instance(type, instance, find);

    auto srvs = records_of<record_srv>(instance, dns_type::srv, find);
    if (!srvs.empty())
        derived.service = service_from(instance, srvs, find);
    return derived;
}

}

#endif
