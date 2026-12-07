#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_RECORD_MATCH_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_RECORD_MATCH_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/address_encode.h"
#include "mdnspp/detail/server_own_rdata.h"
#include "mdnspp/detail/server_enumeration_match.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"

#include <vector>
#include <cstddef>
#include <variant>
#include <string_view>
#include <type_traits>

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

inline bool bytes_match_ours(const detail::expected<std::vector<std::byte>, mdns_error> &theirs,
                             const std::vector<std::byte> &ours)
{
    return theirs.has_value() && !ours.empty() && *theirs == ours;
}

inline bool a_matches_ours(const record_a &r, const service_info &info)
{
    return r.name == info.hostname
        && bytes_match_ours(encode_ipv4(r.address_string), encode_own_rdata(info).a);
}

inline bool aaaa_matches_ours(const record_aaaa &r, const service_info &info)
{
    return r.name == info.hostname
        && bytes_match_ours(encode_ipv6(r.address_string), encode_own_rdata(info).aaaa);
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
