#ifndef HPP_GUARD_MDNSPP_DETAIL_ADVERTISED_ADDRESSES_H
#define HPP_GUARD_MDNSPP_DETAIL_ADVERTISED_ADDRESSES_H

#include "mdnspp/detail/ip_address_ops.h"
#include "mdnspp/detail/native_sockaddr.h"
#include "mdnspp/detail/egress_interface.h"
#include "mdnspp/detail/interface_resolve.h"
#include "mdnspp/detail/interface_addresses.h"

#include "mdnspp/endpoint.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"
#include "mdnspp/network_interface.h"

#include <vector>
#include <cstdint>
#include <optional>
#include <system_error>

namespace mdnspp::detail {

struct announcing_link
{
    const network_interface *nic;
    bool ipv6_valid;
};

// An unpinned IPv6 socket joins and sends wherever the kernel routes each packet, so no IPv6 address of the IPv4
// egress interface is known to be valid where it sends.
inline announcing_link select_announcing_link(const std::vector<network_interface> &interfaces,
                                              const interface_binding &binding, uint32_t pinned_index,
                                              const endpoint &group, std::error_code &ec)
{
    ec.clear();
    if(binding.bound())
        return {find_interface(interfaces, binding), true};
    if(pinned_index != 0)
        return {find_interface(interfaces, interface_binding{.index = pinned_index}), true};
    return {find_egress_interface(interfaces, group, ec), !is_ipv6(group.address)};
}

inline std::optional<ip_address> bound_address(const interface_binding &binding, address_family family)
{
    std::error_code ec;
    const ip_address address = make_ip_address(binding.address, ec);
    return !ec && address.family == family ? std::optional{address} : std::nullopt;
}

inline std::vector<ip_address> advertised_addresses(const interface_binding &binding, const announcing_link &link,
                                                    address_family family)
{
    if(link.nic == nullptr && !binding.address.empty())
    {
        const std::optional<ip_address> bound = bound_address(binding, family);
        return bound ? std::vector{*bound} : std::vector<ip_address>{};
    }
    if(link.nic == nullptr || (family == address_family::ipv6 && !link.ipv6_valid))
        return {};
    return family_addresses(*link.nic, family);
}

// RFC 6762 section 6.2: "it MUST include all addresses that are valid on the interface on which it is sending the
// message".
inline void resolve_advertised_addresses(const interface_binding &binding, const announcing_link &link,
                                         service_info &info)
{
    if(!info.auto_address)
        return;

    for(const address_family family : {address_family::ipv4, address_family::ipv6})
    {
        if(has_family(info.addresses, family))
            continue;
        const std::vector<ip_address> resolved = advertised_addresses(binding, link, family);
        info.addresses.insert(info.addresses.end(), resolved.begin(), resolved.end());
    }
}

}

#endif
