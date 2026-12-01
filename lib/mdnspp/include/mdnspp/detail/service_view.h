#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVICE_VIEW_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVICE_VIEW_H

#include "mdnspp/detail/txt_properties.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/resolved_service_type.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <tuple>
#include <string>
#include <vector>
#include <utility>
#include <variant>
#include <optional>
#include <algorithm>
#include <functional>

namespace mdnspp::detail {

using picked_txt_entries = std::optional<std::vector<service_txt>>;

struct derived_instance
{
    bool ptr_present{false};
    bool txt_present{false};
    std::optional<resolved_service> service{};
};

struct address_lists
{
    std::vector<std::string> ipv4;
    std::vector<std::string> ipv6;

    bool operator==(const address_lists &other) const = default;
};

inline bool has_address(const resolved_service &service)
{
    return !service.ipv4_addresses.empty() || !service.ipv6_addresses.empty();
}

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

template <typename Find>
address_lists address_lists_of(const dns_name &host, Find &find)
{
    return {addresses_of<record_a>(host, dns_type::a, find), addresses_of<record_aaaa>(host, dns_type::aaaa, find)};
}

// RFC 6763 section 6.8: "Generally speaking, every DNS-SD service instance has exactly one TXT record." Several cached
// records are variants, so one is picked whole by a total order on its content that does not depend on arrival.
template <typename Find>
picked_txt_entries picked_txt(const dns_name &instance, Find &find)
{
    picked_txt_entries picked;
    for (const auto &cached : records_of<record_txt>(instance, dns_type::txt, find))
    {
        auto candidate = first_occurrences(std::get<record_txt>(cached.entry.record).entries);
        if (!picked || txt_precedes(candidate, *picked))
            picked = std::move(candidate);
    }
    return picked;
}

template <typename Find, typename AddressesFor>
std::optional<resolved_service> service_from(const dns_name &instance, Find &find, const picked_txt_entries &txt,
                                             AddressesFor &&addresses_for)
{
    auto srvs = records_of<record_srv>(instance, dns_type::srv, find);
    if (srvs.empty())
        return std::nullopt;
    const auto &anchor = *std::ranges::min_element(srvs, srv_precedes);
    const auto &srv = std::get<record_srv>(anchor.entry.record);
    const address_lists &addresses = addresses_for(srv.srv_name);
    return resolved_service{
        .instance_name = instance, .hostname = srv.srv_name, .port = srv.port,
        .txt_entries = txt.value_or(std::vector<service_txt>{}),
        .ipv4_addresses = addresses.ipv4,
        .ipv6_addresses = addresses.ipv6,
        .ttl_remaining = anchor.entry.ttl_remaining,
        .wire_ttl = anchor.entry.wire_ttl,
        .priority = srv.priority, .weight = srv.weight,
    };
}

template <typename Find>
std::optional<resolved_service> service_from(const dns_name &instance, Find &find, const picked_txt_entries &txt)
{
    return service_from(instance, find, txt, [&find](const dns_name &host) { return address_lists_of(host, find); });
}

inline resolved_service partial_from(const dns_name &instance, const picked_txt_entries &txt)
{
    resolved_service partial;
    partial.instance_name = instance;
    partial.txt_entries = txt.value_or(std::vector<service_txt>{});
    return partial;
}

template <typename Find, typename AddressesFor>
derived_instance resolve_instance(const dns_name &instance, Find &&find, AddressesFor &&addresses_for)
{
    auto txt = picked_txt(instance, find);
    return {.txt_present = txt.has_value(), .service = service_from(instance, find, txt, addresses_for)};
}

template <typename Find>
derived_instance resolve_instance(const dns_name &instance, Find &&find)
{
    return resolve_instance(instance, find, [&find](const dns_name &host) { return address_lists_of(host, find); });
}

template <typename Find>
derived_instance derive_instance(const dns_name &type, const dns_name &instance, Find &&find)
{
    auto derived = resolve_instance(instance, find);
    derived.ptr_present = ptr_names_instance(type, instance, find);
    return derived;
}

}

#endif
