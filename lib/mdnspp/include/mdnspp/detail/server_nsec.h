#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_NSEC_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_NSEC_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/ip_address_ops.h"
#include "mdnspp/detail/server_answer_plan.h"

#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>

namespace mdnspp::detail {

enum class nsec_owner : uint8_t
{
    service_name,
    hostname,
};

inline void set_owner_type_bits(std::vector<uint8_t> &bitmap, nsec_owner owner, const mdnspp::service_info &info)
{
    auto set_bit = [&](dns_type type)
    {
        const auto value = detail::to_underlying(type);
        bitmap[value / 8] |= static_cast<uint8_t>(1u << (7u - (value % 8u)));
    };

    if(owner == nsec_owner::service_name)
    {
        set_bit(dns_type::txt);
        set_bit(dns_type::srv);
        return;
    }
    const std::vector<ip_address> &addresses = host_addresses(info);
    if(has_family(addresses, address_family::ipv4))
        set_bit(dns_type::a);
    if(has_family(addresses, address_family::ipv6))
        set_bit(dns_type::aaaa);
}

// RFC 4034 section 4.1.2 window block 0 with trailing zero bytes trimmed. RFC 6762 section 6.1: the bitmap lists the
// types that do exist at the owner name, and "the synthesized Multicast DNS NSEC records MUST NOT have the NSEC bit
// set in the Type Bit Map".
inline std::vector<std::byte> build_nsec_bitmap(nsec_owner owner, const mdnspp::service_info &info)
{
    // SRV (33) is the highest type either owner lists, in byte index 4.
    std::vector<uint8_t> bitmap(5, 0);
    set_owner_type_bits(bitmap, owner, info);

    while(!bitmap.empty() && bitmap.back() == 0)
        bitmap.pop_back();

    if(bitmap.empty())
        return {};

    std::vector<std::byte> result;
    result.reserve(2 + bitmap.size());
    result.push_back(std::byte{0x00}); // window number
    result.push_back(static_cast<std::byte>(bitmap.size()));
    for(auto b : bitmap)
        result.push_back(static_cast<std::byte>(b));

    return result;
}

// RFC 6762 section 6.1: the next domain name is the owner name itself. Empty when no types exist at the owner.
inline std::vector<std::byte> nsec_rdata(const std::vector<std::byte> &owner_name,
                                         nsec_owner owner,
                                         const mdnspp::service_info &info)
{
    auto bitmap = build_nsec_bitmap(owner, info);
    if(bitmap.empty())
        return {};
    std::vector<std::byte> rdata;
    rdata.reserve(owner_name.size() + bitmap.size());
    rdata.insert(rdata.end(), owner_name.begin(), owner_name.end());
    rdata.insert(rdata.end(), bitmap.begin(), bitmap.end());
    return rdata;
}

// RFC 6762 section 6.1: "the TTL given for an NSEC record SHOULD be the same as the TTL that the record would have
// had, had it existed"; with several listed types, the smallest of them.
inline uint32_t nsec_ttl(nsec_owner owner, const mdnspp::service_info &info, const service_options &opts)
{
    if(owner == nsec_owner::service_name)
        return wire_ttl((std::min)(opts.srv_ttl, opts.txt_ttl));
    const std::vector<ip_address> &addresses = host_addresses(info);
    auto ttl = (std::chrono::seconds::max)();
    if(has_family(addresses, address_family::ipv4))
        ttl = (std::min)(ttl, opts.a_ttl);
    if(has_family(addresses, address_family::ipv6))
        ttl = (std::min)(ttl, opts.aaaa_ttl);
    return wire_ttl(ttl);
}

// RFC 6762 section 6.2: a responder that serves one address family per interface "MUST NOT put the corresponding
// automatic NSEC records in replies", so a group member sends a hostname NSEC only when it holds both families and
// denies none.
inline void drop_group_hostname_nsec(answer_plan &plan, const mdnspp::service_info &info, bool in_group)
{
    const std::vector<ip_address> &addresses = host_addresses(info);
    if(in_group && !(has_family(addresses, address_family::ipv4) && has_family(addresses, address_family::ipv6)))
        plan.nsec_hostname = false;
}

}

#endif
