#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_RECORD_MATCH_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_RECORD_MATCH_H

#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/server_own_rdata.h"
#include "mdnspp/detail/server_enumeration_match.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"

#include <span>
#include <variant>
#include <algorithm>
#include <string_view>
#include <type_traits>
#include <system_error>

namespace mdnspp::detail {

inline bool ptr_matches_ours(const record_ptr &r, const service_info &info)
{
    return r.name == info.service_type && r.ptr_name == info.service_name;
}

inline bool enumeration_matches_ours(const record_ptr &r, const service_info &info)
{
    return r.name == dns_name{meta_query_name} && r.ptr_name == info.service_type;
}

// The label of our subtype this PTR carries; empty when it names none of ours.
inline std::string_view subtype_matching_ours(const record_ptr &r, const service_info &info)
{
    if(r.ptr_name != info.service_name)
        return {};
    for(const auto &label : info.subtypes)
    {
        auto owner = subtype_owner_name(label, info);
        if(encode_dns_name(owner).has_value() && r.name == dns_name{owner})
            return label;
    }
    return {};
}

inline bool srv_matches_ours(const record_srv &r, const service_info &info)
{
    return r.name == info.service_name
        && r.port == info.port
        && r.weight == info.weight
        && r.priority == info.priority
        && r.srv_name == info.hostname;
}

// Our TXT and addresses are compared in the form a peer reads them from our announcement.
inline bool txt_matches_ours(const record_txt &r, const service_info &info)
{
    return r.name == info.service_name && r.entries == own_txt_entries(info);
}

inline bool address_matches_ours(std::string_view text, address_family family, std::span<const ip_address> ours)
{
    std::error_code ec;
    const ip_address theirs = make_ip_address(text, ec);
    return !ec && theirs.family == family && std::ranges::find(ours, theirs) != ours.end();
}

inline bool a_matches_ours(const record_a &r, const service_info &info)
{
    return r.name == info.hostname
        && address_matches_ours(r.address_string, address_family::ipv4, encode_own_rdata(info).addresses);
}

inline bool aaaa_matches_ours(const record_aaaa &r, const service_info &info)
{
    return r.name == info.hostname
        && address_matches_ours(r.address_string, address_family::ipv6, encode_own_rdata(info).addresses);
}

// RFC 6762 section 7.1: a record is ours only when owner name, type-specific ownership and rdata all match.
inline bool record_matches_ours(const mdns_record_variant &rec, const service_info &info)
{
    return std::visit([&](const auto &r) -> bool
    {
        using T = std::decay_t<decltype(r)>;
        if constexpr(std::is_same_v<T, record_ptr>)
            return ptr_matches_ours(r, info) || enumeration_matches_ours(r, info)
                || !subtype_matching_ours(r, info).empty();
        else if constexpr(std::is_same_v<T, record_srv>)
            return srv_matches_ours(r, info);
        else if constexpr(std::is_same_v<T, record_txt>)
            return txt_matches_ours(r, info);
        else if constexpr(std::is_same_v<T, record_a>)
            return a_matches_ours(r, info);
        else if constexpr(std::is_same_v<T, record_aaaa>)
            return aaaa_matches_ours(r, info);
        else
            return false;
    }, rec);
}

// RFC 6762 section 9: a record claiming one of our unique names (instance or hostname) with different rdata is a
// conflict that requires re-probing. PTR is shared and never conflicts.
inline bool record_conflicts_ours(const mdns_record_variant &rec, const service_info &info)
{
    return std::visit([&](const auto &r) -> bool
    {
        using T = std::decay_t<decltype(r)>;
        if constexpr(std::is_same_v<T, record_ptr>)
        {
            return false;
        }
        else if constexpr(std::is_same_v<T, record_srv> || std::is_same_v<T, record_txt>)
        {
            return r.name == info.service_name && !record_matches_ours(rec, info);
        }
        else if constexpr(std::is_same_v<T, record_a> || std::is_same_v<T, record_aaaa>)
        {
            return owns_host(info) && r.name == info.hostname && !record_matches_ours(rec, info);
        }
        else
        {
            return false;
        }
    }, rec);
}

}

#endif
